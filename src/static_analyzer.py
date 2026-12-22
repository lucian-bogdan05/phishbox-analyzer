import hashlib
import subprocess
import sys
import yara


def get_sha256(path):
	h = hashlib.sha256()
	with open(path, "rb") as f:
		for chunk in iter(lambda: f.read(4096), b""):
			h.update(chunk)
	return h.hexdigest()


def run_cmd(cmd):
	res = subprocess.run(cmd, capture_output=True, text=True)
	return res.stdout.strip()

def analyze(path):
	print(f"=== Analiza statica: {path} ===")
	print(f"[SHA-256] {get_sha256(path)}")
	print(f"[File Type] {run_cmd(['file', '-b', path])}")

	print("\n[YARA Matches]")
	rules = yara.compile(filepath="rules/phishing.yar")
	matches = rules.match(path)
	for m in matches:
		print(f" - Regula: {m.rule}")
	if not matches:
		print(" - Nicio potrivire")

	print("\n[Strings (primele 10)]")
	out = run_cmd(["strings", "-n", "6", path]).splitlines()
	for line in out[:10]:
		print(f" - {line}")

	print("\n[ExifTool]")
	print(run_cmd(["exiftool", path]))

if __name__ == "__main__":
	if len(sys.argv) != 2:
		print("Folosire: python3 src/static_analyzer.py <fisier>")
		sys.exit(1)
	analyze(sys.argv[1])
