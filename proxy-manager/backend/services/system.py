from subprocess import run, TimeoutExpired

SERVICES = {
	"squid": "squid",
	"ufdbguard": "ufdbguard",
	"winbind": "winbind",
	"samba": "smbd",
}

def get_service_status(service: str) -> str:
	try:
		result = run(
			["/usr/bin/systemctl", "is-active", service],
			capture_output=True,
			text=True,
			timeout=3,
			check=False,
		)

		return result.stdout.strip() or "unknown"

	except (TimeoutExpired, OSError):
		return "unknown"

def get_all_services_status() -> dict:
	return {
		name: get_service_status(service)
		for name, service in SERVICES.items()
	}
