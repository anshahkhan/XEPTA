# XEPTA packaging

Builds the project as a Debian package (Linux desktop app).

```bash
bash packaging/package_deb.sh
```

Output:

- `dist-build/xepta_0.1.0_<arch>.deb`

Install on Debian/Ubuntu/Kali:

```bash
sudo dpkg -i dist-build/xepta_0.1.0_*.deb
sudo apt -f install
```

The package installs:

- Backend + frontend under `/opt/xepta`
- A systemd service `xepta-backend` (backend on `:8737`)
- A launcher `/opt/xepta/run-xepta.sh`

Open http://localhost:3000 after starting (see `run-xepta.sh`).

### Notes

- `pip` is not needed — the backend is Python stdlib only.
- For real tool output, install the security tools on the target:
  `sudo apt install nmap nikto nuclei whois dnsutils`.