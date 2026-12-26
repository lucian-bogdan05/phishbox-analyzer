import argparse
import json
import os
import subprocess
import sys
from datetime import datetime

IMAGE = "phishbox-sandbox"
REPORTS_DIR = "reports"

def build_docker_cmd(mode, target):
	cwd = os.getcwd()
	cmd = [
		"docker", "run", "--rm",
		"--cap-drop=ALL",
		"--read-only",
		"--tmpfs", "/tmp",
		"--memory=512m",
		"--cpus=1",
		"--pids-limit=100",
		"-v", f"{cwd}/src:/app/src:ro",
		"-v", f"{cwd}/rules:/app/rules:ro",
	]

	if mode == "file":
		abs_target = os.path.abspath(target)
		filename = os.path.basename(abs_target)
		cmd += [
			"--network", "none",
			"-v", f"{os.path.dirname(abs_target)}:/app/samples:ro",
			IMAGE,
			"python3", "src/static_analyzer.py", f"/app/samples/{filename}",
		]
	else:
		cmd += [
			IMAGE,
			"python3", "src/url_analyzer.py", target,
			]

	return cmd

def save_report(mode, target, output, return_code):
	os.makedirs(REPORTS_DIR, exist_ok=True)
	ts = datetime.now().strftime("%Y%m%d_%H%M%S")
	report_path = os.path.join(REPORTS_DIR, f"report_{mode}_{ts}.json")

	data = {
		"timestamp": datetime.now().isoformat(),
		"mode": mode,
		"target": target,
		"exit_code": return_code,
		"output": output.splitlines(),
		}

	with open(report_path, "w", encoding="utf-8") as f:
		json.dump(data, f , indent=2, ensure_ascii=False)
	
	return report_path

def main():
	parser = argparse.ArgumentParser(description="PhishBox Analyzer Orchestrator")
	group = parser.add_mutually_exclusive_group(required=True)
	group.add_argument("--file", help="Calea catre fisierul suspect")
	group.add_argument("--url", help="URL-ul suspect de analizat")
	args = parser.parse_args()

	if args.file:
		if not os.path.isfile(args.file):
			print(f"Eroare: fisierul '{args.file}' nu exista.")
			sys.exit(1)
		mode, target = "file", args.file
	else:
		mode, target = "url", args.url

	print(f"[*] Rulare analiza izolata ({mode} pentru: {target}")
	cmd = build_docker_cmd(mode, target)
	res = subprocess.run(cmd, capture_output=True, text=True)

	output = res.stdout.strip()
	if res.stderr.strip():
		output += f"\n[STDERR]\n{res.stderr.strip()}"

	print(output)
	report_path = save_report(mode, target, output, res.returncode)
	print(f"\n[+] Raport salvat in: {report_path}")

if __name__ == "__main__":
	main()
