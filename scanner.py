#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Herramienta de laboratorio para detectar indicios de vulnerabilidades en aplicaciones web.
Selenium (navegación/acción) + BeautifulSoup (parseo) + requests (cabeceras) + tqdm (progreso).

Uso:
  python scanner.py https://target.local --crawl --max-pages 30 --delay 0.8 --out reporte.md

Notas:
  - Ejecutar SÓLO sobre objetivos propios o con autorización por escrito.
  - TLS verificado por defecto. Puede desactivarse con --insecure (no recomendado).
"""
import argparse
import time
import sys
import re
import urllib.parse as up
from collections import deque
from dataclasses import dataclass, field

import requests
from bs4 import BeautifulSoup
from tqdm import tqdm

from selenium import webdriver
from selenium.webdriver.common.by import By
from selenium.webdriver.chrome.options import Options
from selenium.common.exceptions import WebDriverException, NoSuchElementException

# --------------------------- Utilidades ---------------------------

SAFE_INPUT_TYPES = {"text", "search", "email", "password", "url", "tel"}

DEFAULT_PATTERNS = [
    r"(?i)sql syntax",
    r"(?i)mysql|postgresql|odbc|sqlserver",
    r"(?i)unexpected token",
    r"(?i)syntax error",
    r"(?i)exception|traceback",
    r"(?i)<script>alert\(1\)</script>",
    r"(?i)warning:\s",
]

SECURITY_HEADERS = [
    "strict-transport-security",
    "content-security-policy",
    "x-frame-options",
    "x-content-type-options",
    "referrer-policy",
    "permissions-policy",
]

def default_port(scheme:str):
    return 443 if scheme=="https" else 80

def urljoin(base:str, href:str) -> str:
    return up.urljoin(base, href)

def normalize_url(u:str) -> str:
    p = up.urlparse(u)
    # quitar fragmentos, normalizar path final
    path = p.path or "/"
    if path != "/" and path.endswith("/"):
        path = path[:-1]
    return up.urlunparse((p.scheme, p.netloc, path, "", p.query, ""))

def same_site(a: str, b: str) -> bool:
    "Mismo host (ignora esquema y puerto)"
    try:
        ua, ub = up.urlparse(a), up.urlparse(b)
        return (ua.hostname or "").lower() == (ub.hostname or "").lower()
    except Exception:
        return False

# --------------------------- Datos ---------------------------

@dataclass
class Finding:
    url: str
    type: str
    detail: str
    payload: str | None = None

@dataclass
class Report:
    target: str
    findings: list[Finding] = field(default_factory=list)
    pages_scanned: int = 0
    missing_headers: dict[str, list[str]] = field(default_factory=dict)  # url -> [headers]

    def add(self, f: Finding):
        self.findings.append(f)

# --------------------------- Núcleo ---------------------------

class VulnScanner:
    def __init__(self, start_url:str, payloads:list[str], headless:bool=True, delay:float=0.6, timeout:float=10.0, show_progress:bool=True, verify_tls:bool=True):
        self.start_url = start_url
        self.payloads = payloads
        self.delay = delay
        self.timeout = timeout
        self.show_progress = show_progress
        self.verify_tls = verify_tls

        # Selenium
        chrome_opts = Options()
        if headless:
            chrome_opts.add_argument("--headless=new")
        chrome_opts.add_argument("--disable-gpu")
        chrome_opts.add_argument("--no-sandbox")
        chrome_opts.add_argument("--window-size=1300,900")
        self.driver = webdriver.Chrome(options=chrome_opts)
        self.driver.set_page_load_timeout(self.timeout)

        # Requests sesión (para headers)
        self.rs = requests.Session()
        self.rs.headers.update({"User-Agent": "vuln-scanner-lab/1.2"})

    # --------------------- Crawling ---------------------

    def crawl(self, max_pages:int=30):
        """
        BFS por enlaces internos. Reancla el ámbito al primer current_url efectivo
        (útil para redirecciones http->https) y compara por host (same_site).
        """
        start = normalize_url(self.start_url)
        q = deque([start])
        seen = set([start])
        anchor = None  # se fija tras la primera carga con driver.get(...)

        with tqdm(total=max_pages, disable=not self.show_progress, desc="Crawling páginas", unit="pg") as bar:
            while q and len(seen) <= max_pages:
                url = q.popleft()
                yield url
                bar.update(1)
                try:
                    self.driver.get(url)
                    time.sleep(self.delay)
                    if anchor is None:
                        # Reanclar al current_url final (tras redirecciones)
                        anchor = normalize_url(self.driver.current_url)
                    html = self.driver.page_source
                except WebDriverException:
                    continue

                # extraer enlaces internos con BS4
                for link in self._extract_links(html, url):
                    n = normalize_url(link)
                    if n not in seen and (anchor is None or same_site(anchor, n)):
                        seen.add(n)
                        q.append(n)

    def _extract_links(self, html:str, base_url:str) -> list[str]:
        soup = BeautifulSoup(html, "html.parser")
        links = []
        for a in soup.find_all("a", href=True):
            href = a.get("href")
            if href.startswith("javascript:"):
                continue
            links.append(urljoin(base_url, href))
        return links

    # --------------------- Tests ---------------------

    def scan_page(self, url:str, report:Report):
        # 1) Revisar cabeceras con requests
        try:
            r = self.rs.get(url, timeout=self.timeout, allow_redirects=True, verify=self.verify_tls)
            missing = [h for h in SECURITY_HEADERS if h not in (k.lower() for k in r.headers.keys())]
            if missing:
                report.missing_headers[url] = missing
        except requests.RequestException:
            pass

        # 2) Con Selenium obtener HTML y forms, probar payloads
        try:
            self.driver.get(url)
            time.sleep(self.delay)
        except WebDriverException:
            return

        html = self.driver.page_source
        self._detect_text_findings(url, html, report)

        # Encontrar forms con BeautifulSoup
        soup = BeautifulSoup(html, "html.parser")
        forms = soup.find_all("form")

        # Barra de progreso de payloads por página
        total_intentos = len(forms) * len(self.payloads) if self.payloads else 0
        pbar = tqdm(total=total_intentos, disable=not self.show_progress or total_intentos==0,
                    desc=f"Payloads en {url}", unit="try", leave=False)

        for idx, form in enumerate(forms, start=1):
            inputs = form.find_all("input")
            try:
                sel_forms = self.driver.find_elements(By.TAG_NAME, "form")
                if idx-1 < len(sel_forms):
                    sel_form = sel_forms[idx-1]
                else:
                    sel_form = None
            except Exception:
                sel_form = None

            writable = []
            for i in inputs:
                itype = (i.get("type") or "text").lower()
                name_or_id = i.get("name") or i.get("id")
                if itype in SAFE_INPUT_TYPES and name_or_id:
                    writable.append((itype, name_or_id))

            for payload in self.payloads:
                for itype, name in writable:
                    try:
                        elem = None
                        try:
                            elem = self.driver.find_element(By.NAME, name)
                        except NoSuchElementException:
                            elem = self.driver.find_element(By.ID, name)
                        if elem:
                            elem.clear()
                            elem.send_keys(payload)
                    except Exception:
                        pass

                submitted = False
                if sel_form:
                    try:
                        sel_form.submit()
                        submitted = True
                    except Exception:
                        pass
                if not submitted:
                    try:
                        btn = self.driver.find_element(By.CSS_SELECTOR, "button[type=submit],input[type=submit]")
                        btn.click()
                        submitted = True
                    except Exception:
                        pass

                time.sleep(self.delay)
                html2 = self.driver.page_source
                if self._matches_patterns(html2):
                    report.add(Finding(url=url, type="pattern", detail="Patrón de error/ejecución reflejado en respuesta", payload=payload))
                if payload in html2 and not re.search(rf'value=["\']{re.escape(payload)}["\']', html2):
                    report.add(Finding(url=url, type="reflected", detail="Entrada reflejada en la respuesta (posible XSS reflejado)", payload=payload))

                pbar.update(1)

        pbar.close()

    def _detect_text_findings(self, url:str, html:str, report:Report):
        if self._matches_patterns(html):
            report.add(Finding(url=url, type="pattern", detail="Patrón de error/stacktrace visible", payload=None))
        if "method=\"post\"" in html.lower() and not re.search(r'(?i)(csrf|xsrf)', html):
            report.add(Finding(url=url, type="csrf", detail="Formulario POST sin token visible (heurístico)", payload=None))

    def _matches_patterns(self, html:str) -> bool:
        for pat in DEFAULT_PATTERNS:
            if re.search(pat, html):
                return True
        return False

    def close(self):
        try:
            self.driver.quit()
        except Exception:
            pass

# --------------------------- Reporte ---------------------------

def write_markdown(report:Report, path:str):
    lines = []
    lines.append(f"# Informe de indicios de vulnerabilidades (laboratorio)")
    lines.append(f"- **Objetivo**: {report.target}")
    lines.append(f"- **Páginas analizadas**: {report.pages_scanned}")
    lines.append("")
    if report.missing_headers:
        lines.append("## Cabeceras de seguridad ausentes (por URL)")
        for url, headers in report.missing_headers.items():
            items = ", ".join(headers)
            lines.append(f"- {url}: {items}")
        lines.append("")
    lines.append("## Hallazgos")
    if report.findings:
        for f in report.findings:
            payload_txt = f" | payload: `{f.payload}`" if f.payload else ""
            lines.append(f"- **{f.type}** @ {f.url}: {f.detail}{payload_txt}")
    else:
        lines.append("- No se detectaron señales en este recorrido.")
    with open(path, "w", encoding="utf-8") as fh:
        fh.write("\n".join(lines))

# --------------------------- CLI ---------------------------

def main():
    ap = argparse.ArgumentParser(description="Scanner de laboratorio con Selenium + BeautifulSoup + tqdm")
    ap.add_argument("url", help="URL inicial (ej. https://linuxprosto.com)")
    ap.add_argument("--crawl", action="store_true", help="Rastrear enlaces internos (mismo host)")
    ap.add_argument("--max-pages", type=int, default=25, help="Límite de páginas a visitar en modo crawl")
    ap.add_argument("--delay", type=float, default=0.6, help="Delay entre acciones (segundos)")
    ap.add_argument("--timeout", type=float, default=10.0, help="Timeout de carga (segundos)")
    ap.add_argument("--no-headless", action="store_true", help="Mostrar navegador (desactiva headless)")
    ap.add_argument("--payloads", default="payloads.txt", help="Archivo con payloads de diagnóstico")
    ap.add_argument("--out", default="reporte.md", help="Ruta del informe Markdown")
    ap.add_argument("--no-progress", action="store_true", help="Desactiva barras de progreso de terminal")
    ap.add_argument("--insecure", action="store_true", help="Desactiva verificación TLS (requests verify=False)")
    args = ap.parse_args()

    # Desactivar warnings TLS sólo si --insecure
    if args.insecure:
        import urllib3
        urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

    # Cargar payloads
    try:
        with open(args.payloads, "r", encoding="utf-8") as f:
            payloads = [ln.strip() for ln in f if ln.strip() and not ln.strip().startswith("#")]
    except FileNotFoundError:
        print(f"[!] No se encontró {args.payloads}. Cree el archivo con payloads de diagnóstico.", file=sys.stderr)
        return 2

    scanner = VulnScanner(
        start_url=args.url,
        payloads=payloads,
        headless=not args.no_headless,
        delay=args.delay,
        timeout=args.timeout,
        show_progress=not args.no_progress,
        verify_tls=not args.insecure
    )
    report = Report(target=args.url)

    try:
        if args.crawl:
            with tqdm(total=args.max_pages, disable=args.no_progress, desc="Escaneo de páginas", unit="pg") as pages_bar:
                for i, page in enumerate(scanner.crawl(max_pages=args.max_pages), start=1):
                    scanner.scan_page(page, report)
                    report.pages_scanned += 1
                    pages_bar.update(1)
        else:
            scanner.scan_page(args.url, report)
            report.pages_scanned = 1
    finally:
        scanner.close()

    write_markdown(report, args.out)
    print(f"[+] Informe generado en {args.out}")
    if report.findings:
        print(f"[+] Hallazgos: {len(report.findings)}")
    if report.missing_headers:
        print(f"[+] URLs con cabeceras ausentes: {len(report.missing_headers)}")

if __name__ == "__main__":
    raise SystemExit(main())
