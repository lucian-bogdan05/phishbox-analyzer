import socket
import ssl
import sys
from datetime import datetime
from urllib.parse import urlparse

import requests
import whois

def check_whois(domain):
	try:
		w = whois.whois(domain)
		created = w.creation_date
		if isinstance(created, list):
			created = created[0]
		if created:
			age_days = (datetime.now() - created.replace(tzinfo=None)).days
			print(f"[WHOIS] Creat: {created.date()} ({age_days} zile vechime)")
			if age_days < 30:
				print(" -> ATENTIE: Domeniu foarte nou!")
		else:
			print("[WHOIS] Data crearii indisponibila")
	except Exception as e:
		print(f"[WHOIS] Eroare: {e}")

def check_ssl(domain):
	try:
		ctx = ssl.create_default_context()
		with socket.create_connection((domain, 443), timeout=5) as sock:
			with ctx.wrap_socket(sock, server_hostname=domain) as ssock:
				cert = ssock.getpeercert()
				issuer = dict(x[0] for x in cert["issuer"])
				print(f"[SSL] Emitent: {issuer.get('organizationName', 'Necunoscut')}")
				print(f"[SSL] Expira: {cert['notAfter']}")
	except Exception as e:
		print(f"[SSL] Indisponibil / Eroare: {e}")

def check_redirects(url):
	try:
		r = requests.head(url, allow_redirects=True, timeout=5)
		print(f"[HTTP] Status final: {r.status_code}")
		print(f"[HTTP] URL final: {r.url}")
		if r.history:
			print(f"[HTTP] Redirect-uri ({len(r.history)}):")
			for step in r.history:
				print(f"  - {step.status_code} -> {step.url}")
	except Exception as e:
		print(f"[HTTP] Eroare: {e}")

def analyze_url(url):
	if not url.startswith(("http://", "https://")):
		url = "https://" + url
	parsed = urlparse(url)
	domain = parsed.hostname

	print(f"=== Analiza URL: {url} ===")
	print(f"[Scheme] {parsed.scheme} | [Domain] {domain}")

	if parsed.scheme != "https":
		print(" -> ATENTIE: Nu foloseste HTTPS!")
	if domain and (domain.count("-") >= 2 or any(c.isdigit() for c in domain)):
		print(" -> ATENTIE: Posibil typosquatting (cratime/cifre)")

	if domain:
		check_whois(domain)
		check_ssl(domain)
	check_redirects(url)

if __name__=="__main__":
	if len(sys.argv) != 2:
		print("Folosire: python3 src/url_analyzer.py <url>")
		sys.exit(1)
	analyze_url(sys.argv[1])
