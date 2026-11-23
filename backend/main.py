import json
from typing import List, Dict, Any, Optional
from fastapi import FastAPI, WebSocket, WebSocketDisconnect, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel

from .config import settings
from .sanitizer import CommandSanitizer, SecurityValidationError
from .executor import SSHExecutor
from .parsers import parse_tool_output
from .ai.schemas import (
    XAIExplanation,
    ChatMessage,
    SessionContext,
    CommandRequest
)
from .ai.xai_engine import XAIEngine

app = FastAPI(
    title="XEPTA API",
    description="Explainable AI Security Assessment & Reconnaissance Platform",
    version="1.0.0"
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Global session context in memory
active_session = SessionContext(
    target=settings.AUTHORIZED_TARGETS[0] if settings.AUTHORIZED_TARGETS else "scanme.nmap.org",
    authorized_targets=list(settings.AUTHORIZED_TARGETS)
)

executor = SSHExecutor()
xai_engine = XAIEngine()

class PlanRequest(BaseModel):
    prompt: str
    target: Optional[str] = None

class TargetRequest(BaseModel):
    target: str

class SettingsUpdate(BaseModel):
    openrouter_api_key: Optional[str] = None
    openrouter_model: Optional[str] = None
    ssh_host: Optional[str] = None
    ssh_port: Optional[int] = None
    ssh_user: Optional[str] = None
    ssh_password: Optional[str] = None

@app.get("/api/health")
async def health_check():
    # Verify Kali SSH connectivity
    ssh_ok = False
    error_msg = None
    try:
        res = await executor.execute_sync("whoami", authorized_targets=active_session.authorized_targets)
        ssh_ok = res.get("success", False) or "kali" in res.get("stdout", "")
    except Exception as e:
        error_msg = str(e)

    return {
        "status": "online",
        "ssh_connected": ssh_ok,
        "ssh_target": f"{settings.SSH_HOST}:{settings.SSH_PORT}",
        "error": error_msg,
        "active_target": active_session.target
    }

@app.get("/api/scope")
async def get_scope():
    return {
        "active_target": active_session.target,
        "authorized_targets": active_session.authorized_targets
    }

@app.post("/api/scope")
async def add_scope(req: TargetRequest):
    t = req.target.strip()
    if not t:
        raise HTTPException(status_code=400, detail="Target cannot be empty.")
    if t not in active_session.authorized_targets:
        active_session.authorized_targets.append(t)
    active_session.target = t
    return {"message": f"Added '{t}' to authorized scope.", "authorized_targets": active_session.authorized_targets}

@app.get("/api/tools")
async def list_tools():
    return {
        "approved_tools": settings.APPROVED_TOOLS,
        "status": "ready"
    }

@app.post("/api/ai/plan", response_model=XAIExplanation)
async def generate_plan(req: PlanRequest):
    if req.target:
        active_session.target = req.target.strip()
    explanation = await xai_engine.plan_next_step(req.prompt, active_session)
    return explanation

@app.post("/api/execute")
async def execute_command(req: CommandRequest):
    target_to_use = req.target or active_session.target
    # Ensure target is authorized unless explicit override requested
    if not CommandSanitizer.is_scope_authorized(target_to_use, active_session.authorized_targets):
        raise HTTPException(status_code=403, detail=f"Target '{target_to_use}' is not in authorized scope.")

    res = await executor.execute_sync(req.command, active_session.authorized_targets)
    if not res["success"] and res["error"]:
        raise HTTPException(status_code=400, detail=res["error"])

    # Parse output into structured format
    parsed = parse_tool_output(res["binary"], res["stdout"])

    # Update session context
    if "open_ports" in parsed:
        for p in parsed["open_ports"]:
            if p not in active_session.discovered_ports:
                active_session.discovered_ports.append(p)
    if "services" in parsed:
        active_session.discovered_services.extend(parsed["services"])
    if "findings" in parsed:
        active_session.vulnerabilities.extend(parsed["findings"])

    return {
        "command": res["command"],
        "exit_code": res["exit_code"],
        "duration": res["duration"],
        "raw_stdout": res["stdout"],
        "raw_stderr": res["stderr"],
        "parsed": parsed
    }

@app.get("/api/findings")
async def get_findings():
    return {
        "target": active_session.target,
        "discovered_ports": sorted(active_session.discovered_ports),
        "discovered_services": active_session.discovered_services,
        "vulnerabilities": active_session.vulnerabilities
    }

@app.get("/api/settings")
async def get_settings():
    return {
        "openrouter_api_key_set": bool(settings.OPENROUTER_API_KEY),
        "openrouter_model": settings.OPENROUTER_MODEL,
        "ssh_host": settings.SSH_HOST,
        "ssh_port": settings.SSH_PORT,
        "ssh_user": settings.SSH_USER
    }

@app.post("/api/settings")
async def update_settings(update: SettingsUpdate):
    global xai_engine, executor
    if update.openrouter_api_key is not None:
        settings.OPENROUTER_API_KEY = update.openrouter_api_key
        xai_engine.api_key = update.openrouter_api_key
    if update.openrouter_model is not None:
        settings.OPENROUTER_MODEL = update.openrouter_model
        xai_engine.model = update.openrouter_model
    if update.ssh_host is not None:
        settings.SSH_HOST = update.ssh_host
        executor.host = update.ssh_host
    if update.ssh_port is not None:
        settings.SSH_PORT = update.ssh_port
        executor.port = update.ssh_port
    if update.ssh_user is not None:
        settings.SSH_USER = update.ssh_user
        executor.username = update.ssh_user
    if update.ssh_password is not None:
        settings.SSH_PASSWORD = update.ssh_password
        executor.password = update.ssh_password

    return {"status": "updated"}

@app.websocket("/ws/session")
async def websocket_session(websocket: WebSocket):
    """
    Real-time bidirectional WebSocket streaming:
    1. Client triggers execution: {"action": "execute", "command": "...", "target": "..."}
    2. Server streams stdout lines live to UI terminal.
    3. Server delivers parsed findings upon completion.
    """
    await websocket.accept()
    try:
        while True:
            data = await websocket.receive_text()
            payload = json.loads(data)
            action = payload.get("action")

            if action == "execute":
                command = payload.get("command", "")
                target = payload.get("target") or active_session.target

                # Stream execution
                accumulated_stdout = []
                async for event in executor.execute_stream(command, active_session.authorized_targets):
                    await websocket.send_json(event)
                    if event.get("type") == "stdout":
                        accumulated_stdout.append(event.get("text", ""))
                    elif event.get("type") == "done":
                        binary = event.get("binary", "")
                        parsed = parse_tool_output(binary, "".join(accumulated_stdout))
                        # Update global context
                        if "open_ports" in parsed:
                            for p in parsed["open_ports"]:
                                if p not in active_session.discovered_ports:
                                    active_session.discovered_ports.append(p)
                        if "findings" in parsed:
                            active_session.vulnerabilities.extend(parsed["findings"])

                        await websocket.send_json({
                            "type": "parsed_findings",
                            "data": parsed
                        })

            elif action == "plan":
                prompt = payload.get("prompt", "")
                target = payload.get("target") or active_session.target
                if target:
                    active_session.target = target
                plan = await xai_engine.plan_next_step(prompt, active_session)
                await websocket.send_json({
                    "type": "plan",
                    "data": plan.model_dump()
                })

    except WebSocketDisconnect:
        pass
    except Exception as e:
        try:
            await websocket.send_json({"type": "error", "message": str(e)})
        except:
            pass
