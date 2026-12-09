# =============================================================
# SAAF Pro — enhancements/teams_browser.py
# Envio de reportes a Microsoft Teams SIN webhook, Power Automate ni Workflows.
#
# Mecanismo: una cuenta de usuario normal de Teams (con permiso para escribir
# en el chat/canal destino) inicia sesion UNA vez, de forma legitima y
# manual (incluido el MFA), en un perfil de Chromium propio de SAAF. Despues
# el servicio abre Teams Web con ese perfil (sin pantalla), entra al chat,
# escribe el reporte y lo envia.
#
# Un envio solo se da por bueno si se VERIFICA: tras pulsar «Enviar» el
# modulo busca en la lista de mensajes del chat una referencia unica
# (SAAF-xxxxxx), recarga la pagina y vuelve a comprobarla, y guarda una
# captura como evidencia. Si no aparece, el resultado es un ERROR, nunca un
# «exito» por haber hecho clic.
#
# NO se elude MFA ni ningun control de acceso: si la sesion caduca o Microsoft
# pide volver a autenticar, el envio falla con SESSION_EXPIRED, se avisa por
# correo y hay que repetir  `python scripts/python/teams_login.py`.
# =============================================================

import contextlib
import json
import os
import re
import shutil
import sys
import threading
import time
import uuid
from pathlib import Path
from urllib.parse import urlparse

from .log import BASE_DIR, LOG_DIR, get_logger

log = get_logger()

PROFILE_DIR = Path(os.environ.get("SAAF_TEAMS_PROFILE_DIR", str(BASE_DIR / "data" / "teams_profile")))
PROOF_DIR = Path(os.environ.get("SAAF_TEAMS_PROOF_DIR", str(LOG_DIR / "teams_proof")))
CHROMIUM_PATH = os.environ.get("SAAF_CHROMIUM_PATH", "").strip() or None
HEADLESS = os.environ.get("SAAF_TEAMS_HEADLESS", "1").strip() != "0"
NAV_TIMEOUT_MS = int(float(os.environ.get("SAAF_TEAMS_NAV_TIMEOUT", "60")) * 1000)
VERIFY_TIMEOUT_S = float(os.environ.get("SAAF_TEAMS_VERIFY_TIMEOUT", "40"))
LOCK_WAIT_S = float(os.environ.get("SAAF_TEAMS_LOCK_WAIT", "180"))
MAX_ATTEMPTS = int(os.environ.get("SAAF_TEAMS_ATTEMPTS", "3"))
MAX_CHARS = 6000
TEAMS_URL = "https://teams.microsoft.com/v2/"


def home_url(chat_url: str = "") -> str:
    """Pagina de inicio de Teams del MISMO dominio que el chat: la sesion de teams.live.com (cuenta personal)
    y la de teams.microsoft.com (cuenta de trabajo/escuela) son distintas."""
    host = (urlparse(chat_url or "").hostname or "").lower()
    if host.endswith("teams.live.com"):
        return "https://teams.live.com/v2/"
    if host.endswith("teams.cloud.microsoft"):
        return "https://teams.cloud.microsoft/"
    return TEAMS_URL


def _login_msg(page) -> str:
    try:
        host = urlparse(page.url).hostname or "?"
    except Exception:
        host = "?"
    return f"Teams pide iniciar sesión de nuevo (página: {host}). Ejecuta: " + login_hint()

TEAMS_HOSTS = ("teams.microsoft.com", "teams.cloud.microsoft", "teams.live.com")
LOGIN_HOSTS = ("login.microsoftonline.com", "login.live.com", "login.microsoft.com", "account.live.com",
               "sts.", "adfs.")

# Codigos de resultado
OK = "OK"
SESSION_EXPIRED = "SESSION_EXPIRED"
NO_PLAYWRIGHT = "NO_PLAYWRIGHT"
NO_BROWSER = "NO_BROWSER"
NO_TARGET = "NO_TARGET"
TARGET_NOT_FOUND = "TARGET_NOT_FOUND"
WRONG_CHAT = "WRONG_CHAT"
COMPOSER_NOT_FOUND = "COMPOSER_NOT_FOUND"
TB_VERSION = "2026-12-08b"
NOT_DELIVERED = "NOT_DELIVERED"
NETWORK = "NETWORK"
BUSY = "BUSY"
MFA_REQUIRED = "MFA_REQUIRED"
BAD_CREDENTIALS = "BAD_CREDENTIALS"
ERROR = "ERROR"

# Selectores de la interfaz de Teams Web (la UI cambia con el tiempo). Se pueden
# reemplazar sin tocar el codigo: SAAF_TEAMS_SELECTORS='{"composer": ["..."]}'
# (JSON en la variable o ruta a un archivo .json). Ver  teams_login.py --diagnose.
SELECTORS = {
    "composer": ['[data-tid="ckeditor"][contenteditable="true"]', '[data-tid="ckeditor"]',
                 'div[role="textbox"][contenteditable="true"]'],
    "send": ['button[data-tid="newMessageCommands-send"]', 'button[aria-label^="Send"]',
             'button[aria-label^="Enviar"]'],
    "messages": ['[data-tid="chat-pane-message"]', '[data-tid="channel-pane-message"]',
                 '[data-tid="message-body"]', '[data-tid="messageBodyContent"]', 'div[id^="message-body-"]'],
    "title": ['[data-tid="chat-title"]', '[data-tid="chat-header-title"]', '[data-tid="thread-header"]',
              '[data-tid="channel-header-title"]'],
    "chat_list_item": ['[data-tid="chat-list-item"]', '[data-tid="chat-list"] [role="treeitem"]',
                       '[role="tree"] [role="treeitem"]', '[data-tid="chat-list"] [role="listitem"]'],
    "web_app_link": ['[data-tid="joinOnWeb"]', 'a:has-text("Use the web app instead")',
                     'a:has-text("Usar la aplicación web")', 'a:has-text("Continue on this browser")',
                     'a:has-text("Continuar en este explorador")'],
    "ready": ['[data-tid="app-bar-wrapper"]', '[data-tid="app-layout-area--nav-bar"]',
              'nav[aria-label="Teams"]', '[data-tid="app-bar-chat"]'],
}
_FAILED_TEXT = re.compile(r"(failed to send|couldn.t send|no se pudo enviar|error al enviar|retry|reintentar)", re.I)


def _load_selector_overrides():
    raw = os.environ.get("SAAF_TEAMS_SELECTORS", "").strip()
    if not raw:
        return
    try:
        data = json.loads(Path(raw).read_text(encoding="utf-8")) if not raw.startswith("{") else json.loads(raw)
        for k, v in data.items():
            if k in SELECTORS and isinstance(v, list) and all(isinstance(x, str) for x in v):
                SELECTORS[k] = v + [s for s in SELECTORS[k] if s not in v]
    except Exception as e:  # noqa
        log.warning("SAAF_TEAMS_SELECTORS no es válido: %s", e.__class__.__name__)


_load_selector_overrides()


# ------------------------------------------------------------------
# Validacion de destino y texto
# ------------------------------------------------------------------
_tl = threading.local()


def clean_profile(name: str) -> str:
    return re.sub(r"[^a-z0-9_-]", "", (name or "").lower())[:30]


def set_profile(name: str):
    """Cuenta/perfil de Teams a usar en este hilo. '' = perfil por defecto (el de siempre)."""
    _tl.profile = clean_profile(name)


def profile_name() -> str:
    return getattr(_tl, "profile", "") or ""


def profile_dir() -> Path:
    """Cada cuenta (p. ej. personal y de trabajo) usa su propio perfil: las sesiones de Microsoft se pisarian."""
    n = profile_name()
    return PROFILE_DIR if not n else PROFILE_DIR.parent / f"teams_profile_{n}"


def cookies_file() -> Path:
    n = profile_name()
    return PROFILE_DIR.parent / ("teams_cookies.json" if not n else f"teams_cookies_{n}.json")


def login_hint() -> str:
    n = profile_name()
    return "venv/bin/python opt/saaf/scripts/python/teams_login.py" + (f" --profile {n}" if n else "") + " --chat-url \"<enlace>\""


def _say(msg: str):
    """Registra un paso del envio (enhancements.log) y lo muestra si hay un callback de progreso."""
    t0 = getattr(_tl, "t0", None)
    line = f"[{time.time() - t0:5.1f}s] {msg}" if t0 else msg
    log.info("Teams: %s", line)
    cb = getattr(_tl, "cb", None)
    if cb:
        try:
            cb(line)
        except Exception:
            pass


def valid_chat_url(url: str) -> bool:
    try:
        u = urlparse((url or "").strip())
    except Exception:
        return False
    if u.scheme != "https" or not u.netloc:
        # solo para pruebas locales (servidor falso)
        return os.environ.get("SAAF_TEAMS_ALLOW_ANY_HOST") == "1" and u.scheme in ("http", "https") and bool(u.netloc)
    host = u.hostname or ""
    return os.environ.get("SAAF_TEAMS_ALLOW_ANY_HOST") == "1" or any(host == h or host.endswith("." + h) for h in TEAMS_HOSTS)


def new_marker(prefix: str = "SAAF") -> str:
    return f"{prefix}-{uuid.uuid4().hex[:6].upper()}"


def sanitize_line(line: str) -> str:
    """Evita que el editor de Teams interprete el texto (emoji, menciones, listas, enlaces)."""
    s = (line or "").replace("\r", "").replace("\t", " ")
    s = re.sub(r":(?=[A-Za-z0-9_+\-]{2})", ": ", s)        # ":ok" abre el selector de emoji
    s = s.replace("@", "(at)")                              # menciones
    s = re.sub(r"^(\s*)([-*+]|\d+[.)])\s", r"\1• ", s)      # listas automaticas
    return s.rstrip()


def prepare_lines(lines, marker: str) -> list:
    out, total = [], 0
    for ln in lines:
        for part in str(ln).split("\n"):
            part = sanitize_line(part)
            total += len(part) + 1
            if total > MAX_CHARS:
                out.append("… (reporte recortado; el detalle completo está en el dashboard de SAAF Pro)")
                total = -1
                break
            out.append(part)
        if total < 0:
            break
    out.append(f"Ref: {marker}")
    return out


# ------------------------------------------------------------------
# Perfil, bloqueo y navegador
# ------------------------------------------------------------------
@contextlib.contextmanager
def profile_lock(wait_s: float = None):
    """Un solo proceso a la vez usa el perfil (scheduler y dashboard comparten el mismo)."""
    import fcntl

    pd = profile_dir()
    pd.mkdir(parents=True, exist_ok=True)
    try:
        pd.chmod(0o700)
    except OSError:
        pass
    fh = open(PROFILE_DIR.parent / (".saaf_teams.lock" if not profile_name() else f".saaf_teams_{profile_name()}.lock"), "w")
    deadline = time.time() + (LOCK_WAIT_S if wait_s is None else wait_s)
    got = False
    try:
        while True:
            try:
                fcntl.flock(fh, fcntl.LOCK_EX | fcntl.LOCK_NB)
                got = True
                break
            except OSError:
                if time.time() >= deadline:
                    break
                time.sleep(1)
        yield got
    finally:
        if got:
            with contextlib.suppress(Exception):
                fcntl.flock(fh, fcntl.LOCK_UN)
        fh.close()


def _clear_stale_chromium_locks():
    """Tras un reinicio o caida, Chromium deja SingletonLock; como ya tenemos el bloqueo propio, es huerfano."""
    for n in ("SingletonLock", "SingletonCookie", "SingletonSocket"):
        p = profile_dir() / n
        with contextlib.suppress(OSError):
            if p.is_symlink() or p.exists():
                p.unlink()


_PW_IMPORT_ERROR = ""


def _import_playwright():
    global _PW_IMPORT_ERROR
    try:
        import importlib
        importlib.invalidate_caches()  # por si se instalo con el proceso (Streamlit/scheduler) ya corriendo
        from playwright.sync_api import sync_playwright, TimeoutError as PWTimeout, Error as PWError
        _PW_IMPORT_ERROR = ""
        return sync_playwright, PWTimeout, PWError
    except Exception as e:  # noqa
        _PW_IMPORT_ERROR = f"{e.__class__.__name__}: {str(e)[:200]}"
        log.warning("No se pudo importar Playwright con %s -> %s", sys.executable, _PW_IMPORT_ERROR)
        return None, None, None


def playwright_ready() -> tuple:
    sp, _, _ = _import_playwright()
    if not sp:
        py = sys.executable or "python"
        if _PW_IMPORT_ERROR.startswith(("ModuleNotFoundError", "ImportError: No module named")) \
                and "playwright" in _PW_IMPORT_ERROR:
            return False, (f"Falta Playwright en el Python que ejecuta SAAF ({py}). "
                           f"Instala con: {py} -m pip install playwright  y luego reinicia el servicio. "
                           f"[{_PW_IMPORT_ERROR}]")
        return False, (f"Playwright está instalado pero no carga en {py}: {_PW_IMPORT_ERROR}. "
                       f"Prueba: {py} -m pip install --force-reinstall playwright greenlet pyee")
    return True, ""


def _launch(pw, headless: bool):
    profile_dir().mkdir(parents=True, exist_ok=True)
    _clear_stale_chromium_locks()
    kw = dict(headless=headless, viewport={"width": 1440, "height": 900}, locale="es-CO",
              timezone_id="America/Bogota", args=["--no-first-run", "--no-default-browser-check", "--disable-dev-shm-usage"])
    if CHROMIUM_PATH:
        kw["executable_path"] = CHROMIUM_PATH
    _say("Iniciando navegador " + ("(sin ventana)" if headless else "(con ventana)") + "…")
    try:
        ctx = pw.chromium.launch_persistent_context(str(profile_dir()), **kw)
    except Exception as e:  # noqa
        msg = str(e)
        if "executable_path" in kw or not _missing_browser(msg):
            raise
        # El Chromium propio de Playwright no esta instalado (o no para esta version): usar el del sistema,
        # el mismo que usa el scraper de Node (config/chromium.path).
        alt = system_chromium()
        if not alt:
            raise RuntimeError("NO_BROWSER: Playwright buscó su Chromium en " + _missing_path(msg) +
                               " y tampoco hay Chromium del sistema (config/chromium.path, chromium, chromium-browser, google-chrome).")
        _say(f"Playwright no tiene su Chromium instalado; usando el del sistema: {alt}")
        log.info("Teams: Chromium de Playwright ausente (%s); se usa %s", _missing_path(msg), alt)
        kw["executable_path"] = alt
        try:
            ctx = pw.chromium.launch_persistent_context(str(profile_dir()), **kw)
        except Exception as e2:  # noqa
            raise RuntimeError(f"NO_BROWSER: tampoco arrancó el Chromium del sistema ({alt}): {str(e2).splitlines()[0][:200]}")
    restore_cookies(ctx)
    return ctx


def _missing_browser(msg: str) -> bool:
    m = (msg or "").lower()
    return "executable doesn't exist" in m or ("executable" in m and "exist" in m) or "playwright install" in m


def _missing_path(msg: str) -> str:
    m = re.search(r"Executable doesn't exist at (\S+)", msg or "")
    return m.group(1) if m else (os.environ.get("PLAYWRIGHT_BROWSERS_PATH") or "~/.cache/ms-playwright")


def system_chromium() -> str:
    """Ruta de un Chromium/Chrome del sistema, o ''."""
    cands = []
    with contextlib.suppress(Exception):
        cands.append((BASE_DIR / "config" / "chromium.path").read_text(encoding="utf-8").strip())
    cands += [shutil.which(n) or "" for n in ("chromium", "chromium-browser", "google-chrome", "google-chrome-stable")]
    cands += ["/snap/bin/chromium", "/usr/bin/chromium", "/usr/bin/chromium-browser"]
    for c in cands:
        if c and os.path.isfile(c) and os.access(c, os.X_OK):
            return c
    return ""


# Microsoft guarda parte de la sesion en cookies «de sesion» (sin fecha de caducidad), que Chromium
# descarta al cerrarse aunque el perfil sea persistente. Se guardan aparte y se restauran al abrir.


def save_cookies(ctx):
    """Llamar SOLO cuando la sesion esta activa (nunca tras ver el login)."""
    try:
        data = ctx.cookies()
        cf = cookies_file()
        cf.parent.mkdir(parents=True, exist_ok=True)
        tmp = cf.with_suffix(".tmp")
        fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(data, fh)
        os.replace(tmp, cf)
    except Exception as e:  # noqa
        log.warning("No se pudieron guardar las cookies de Teams: %s", e.__class__.__name__)


def restore_cookies(ctx):
    try:
        cf = cookies_file()
        if cf.exists():
            ctx.add_cookies(json.loads(cf.read_text(encoding="utf-8")))
    except Exception as e:  # noqa
        log.warning("No se pudieron restaurar las cookies de Teams: %s", e.__class__.__name__)


def _first(page, key, timeout_ms=0, visible=True):
    """Primer locator de SELECTORS[key] que exista (espera hasta timeout_ms en total)."""
    end = time.time() + timeout_ms / 1000.0
    while True:
        for sel in SELECTORS[key]:
            try:
                loc = page.locator(sel)
                if loc.count() > 0:
                    cand = loc.last
                    if not visible or cand.is_visible():
                        return cand
            except Exception:
                continue
        if time.time() >= end:
            return None
        time.sleep(0.4)


def is_login_page(page) -> bool:
    try:
        host = (urlparse(page.url).hostname or "").lower()
        if any(host == h or host.startswith(h) or host.endswith("." + h) for h in LOGIN_HOSTS):
            return True
        return page.locator('input[name="loginfmt"], input[type="password"], #i0116').count() > 0 \
            and not _first(page, "composer")
    except Exception:
        return False


def _wait_ready(page, timeout_ms):
    """Espera a que Teams cargue (barra de apps o editor) o aparezca el login. -> 'ready' | 'login' | 'timeout'."""
    end = time.time() + timeout_ms / 1000.0
    while time.time() < end:
        if is_login_page(page):
            return "login"
        link = _first(page, "web_app_link")
        if link:
            with contextlib.suppress(Exception):
                link.click(timeout=3000)
        if _first(page, "ready") or _first(page, "composer"):
            return "ready"
        time.sleep(0.7)
    return "login" if is_login_page(page) else "timeout"


# ------------------------------------------------------------------
# Re-inicio de sesion con las credenciales guardadas (solo si la sesion caduco)
# ------------------------------------------------------------------
_MFA_TEXT = re.compile(r"(verify your identity|verifica tu identidad|approve sign.?in|aprobar la solicitud|aprueba la solicitud|"
                       r"enter code|escribe el c[oó]digo|introduce el c[oó]digo|authenticator|autenticador|"
                       r"more information required|se necesita m[aá]s informaci[oó]n|prove you.re not a robot|captcha)", re.I)
_KMSI_TEXT = re.compile(r"(stay signed in|mantener la sesi[oó]n iniciada|keep me signed in)", re.I)


def _click_primary(page):
    for sel in ("#idSIButton9", 'input[type="submit"]', 'button[type="submit"]'):
        try:
            b = page.locator(sel)
            if b.count() > 0 and b.first.is_visible():
                b.first.click(timeout=3000)
                return True
        except Exception:
            continue
    return False


def _auto_login(page, creds: dict, timeout_s: float = 90.0) -> tuple:
    """
    Escribe usuario y contrasena en la pantalla de Microsoft. NO elude MFA, captcha ni ningun control: si
    Microsoft pide una verificacion adicional se detiene con MFA_REQUIRED. (ok, codigo, mensaje)
    """
    _say("La sesión caducó: intentando iniciar sesión con las credenciales guardadas…")
    end = time.time() + timeout_s
    did_user = did_pw = False
    pw_at = 0.0
    kmsi_clicks = 0
    while time.time() < end:
        if not is_login_page(page) and (_first(page, "ready") or _first(page, "composer")):
            _say("Sesión iniciada con las credenciales guardadas.")
            return True, OK, ""
        try:
            body = page.inner_text("body", timeout=2000)[:4000]
        except Exception:
            body = ""
        try:
            u = page.locator('input[name="loginfmt"]:visible')
            pw = page.locator('input[name="passwd"]:visible')
            err = page.locator("#usernameError:visible, #passwordError:visible, #i0118Error:visible, #idTD_Error:visible")
            if err.count() > 0:
                return False, BAD_CREDENTIALS, "Microsoft rechazó el usuario o la contraseña guardados. Actualízalos en General → Teams."
            if u.count() > 0 and not did_user:
                u.first.fill(creds["user"])
                _click_primary(page)
                did_user = True
            elif pw.count() > 0 and not did_pw:
                pw.first.fill(creds["password"])
                _click_primary(page)
                did_pw, pw_at = True, time.time()
            elif pw.count() > 0 and did_pw and time.time() - pw_at > 6:
                return False, BAD_CREDENTIALS, "La contraseña guardada no fue aceptada. Actualízala en General → Teams."
            elif _KMSI_TEXT.search(body) and kmsi_clicks < 3:
                _click_primary(page)  # «Sí» a mantener la sesion iniciada
                kmsi_clicks += 1
            elif _MFA_TEXT.search(body) or page.locator("#idTxtBx_SAOTCC_OTC, #idDiv_SAOTCAS_Title, #displaySign").count() > 0:
                return False, MFA_REQUIRED, ("Microsoft pide una verificación adicional (MFA/captcha) que no se puede automatizar. "
                                             "Inicia sesión a mano con teams_login.py; la sesión durará hasta que Microsoft la cierre.")
        except Exception:
            pass
        page.wait_for_timeout(900)
    return False, SESSION_EXPIRED, ("No se reconoció la pantalla de inicio de sesión (¿SSO corporativo?). "
                                    "Inicia sesión a mano con teams_login.py.")


# ------------------------------------------------------------------
# Abrir el chat correcto
# ------------------------------------------------------------------
def _title_text(page) -> str:
    t = _first(page, "title")
    parts = []
    if t:
        with contextlib.suppress(Exception):
            parts.append(t.inner_text(timeout=2000))
    with contextlib.suppress(Exception):
        parts.append(page.title())
    return " | ".join(parts)


def _chat_matches(page, name: str) -> bool:
    return _norm(name) in _norm(_title_text(page))


def _norm(s: str) -> str:
    return re.sub(r"\s+", " ", (s or "")).strip().casefold()


def open_target(page, chat_url: str, chat_name: str) -> tuple:
    """(ok, code, mensaje). Abre el destino y comprueba que es el chat esperado."""
    _say("Abriendo " + ((urlparse(chat_url).hostname or "Teams") if chat_url else "Teams") + "…")
    if chat_url:
        page.goto(chat_url, wait_until="domcontentloaded", timeout=NAV_TIMEOUT_MS)
        state = _wait_ready(page, NAV_TIMEOUT_MS)
        if state == "login":
            return False, SESSION_EXPIRED, _login_msg(page)
        if state == "timeout":
            return False, NETWORK, "Teams no terminó de cargar."
    else:
        page.goto(home_url(chat_url), wait_until="domcontentloaded", timeout=NAV_TIMEOUT_MS)
        state = _wait_ready(page, NAV_TIMEOUT_MS)
        if state == "login":
            return False, SESSION_EXPIRED, _login_msg(page)
        if state == "timeout":
            return False, NETWORK, "Teams no terminó de cargar."

    _say("Teams cargó. Comprobando que el chat abierto es el correcto…")
    if chat_name and not _chat_matches(page, chat_name):
        # Buscar el chat por nombre en la lista lateral
        found = False
        for sel in SELECTORS["chat_list_item"]:
            try:
                items = page.locator(sel).filter(has_text=re.compile(re.escape(chat_name), re.I))
                if items.count() > 0:
                    items.first.click(timeout=5000)
                    found = True
                    break
            except Exception:
                continue
        if not found:
            return False, TARGET_NOT_FOUND, f"No se encontró el chat «{chat_name}» en la cuenta de Teams."
        deadline = time.time() + 10
        while time.time() < deadline and not _chat_matches(page, chat_name):
            time.sleep(0.5)
        if not _chat_matches(page, chat_name):
            return False, WRONG_CHAT, f"El chat abierto no es «{chat_name}»; no se envía nada."
    if not _first(page, "composer", timeout_ms=15000):
        return False, COMPOSER_NOT_FOUND, ("No se encontró el cuadro para escribir mensajes (¿la cuenta no tiene permiso "
                                           "para escribir en este chat/canal, o cambió la interfaz de Teams?).")
    _say("Chat listo y cuadro de mensaje encontrado.")
    return True, OK, ""


# ------------------------------------------------------------------
# Escritura y verificacion
# ------------------------------------------------------------------
def _type_message(page, lines):
    _say(f"Escribiendo el reporte ({len(lines)} líneas)…")
    comp = _first(page, "composer", timeout_ms=5000)
    comp.click()
    page.keyboard.press("Control+A")
    page.keyboard.press("Delete")
    for i, ln in enumerate(lines):
        if i:
            page.keyboard.press("Shift+Enter")
        if ln:
            page.keyboard.insert_text(ln)
    return comp


def _composer_text(page) -> str:
    c = _first(page, "composer")
    if not c:
        return ""
    with contextlib.suppress(Exception):
        return c.inner_text(timeout=1500)
    return ""


def _submit(page):
    _say("Pulsando Enviar…")
    btn = _first(page, "send", timeout_ms=3000)
    if btn:
        btn.click()
    else:
        page.keyboard.press("Enter")


def _message_state(page, marker: str) -> str:
    """'delivered' | 'failed' | 'absent'. Busca el marcador SOLO en mensajes publicados (no en el editor)."""
    for sel in SELECTORS["messages"]:
        try:
            loc = page.locator(sel).filter(has_text=marker)
            if loc.count() > 0:
                txt = ""
                with contextlib.suppress(Exception):
                    txt = loc.last.locator("xpath=ancestor-or-self::*[self::div or self::li][position()<=4]").last.inner_text(timeout=1500)
                if _FAILED_TEXT.search(txt or "") and marker in (txt or ""):
                    # el texto del propio reporte podria contener «retry»; solo cuenta si hay icono/estado de fallo
                    if page.locator('[data-tid*="send-failed"], [data-tid*="failed"], [aria-label*="Failed" i], [aria-label*="No se pudo" i]').count() > 0:
                        return "failed"
                return "delivered"
        except Exception:
            continue
    # Respaldo independiente de la interfaz: la referencia unica visible como texto FUERA del cuadro de
    # escritura (que ya se vacio al enviar). Sirve aunque Teams cambie los nombres internos de sus elementos.
    try:
        hits = page.get_by_text(marker)
        n = hits.count()
        for i in range(min(n, 5)):
            el = hits.nth(i)
            in_editor = el.locator('xpath=ancestor-or-self::*[@contenteditable="true" or @role="textbox"]').count() > 0
            if not in_editor and el.is_visible():
                if page.locator('[data-tid*="send-failed"], [aria-label*="Failed" i], [aria-label*="No se pudo" i]').count() > 0:
                    return "failed"
                return "delivered"
    except Exception:
        pass
    return "absent"


def _wait_delivered(page, marker: str, timeout_s: float) -> str:
    end = time.time() + timeout_s
    state = "absent"
    while time.time() < end:
        state = _message_state(page, marker)
        if state != "absent":
            return state
        time.sleep(0.8)
    return state


def _proof(page, marker: str) -> str:
    try:
        PROOF_DIR.mkdir(parents=True, exist_ok=True)
        p = PROOF_DIR / f"{marker}.png"
        page.screenshot(path=str(p))
        if marker.startswith("fail-"):  # para diagnosticar cambios de interfaz
            (PROOF_DIR / f"{marker}.html").write_text(page.content()[:400000], encoding="utf-8")
        return str(p)
    except Exception:
        return ""


# Peticion con la que Teams entrega un mensaje al servicio de chat: POST .../conversations/<id>/messages.
# Un mensaje que solo se ve en pantalla pero cuyo POST no recibio 2xx queda «pendiente» (circulo hueco) y
# NO esta entregado. Es la confirmacion real, independiente de la interfaz.
_MSG_POST = re.compile(r"/conversations/[^/]+/messages(?:[/?]|$)", re.I)


def _body_has(req, marker: str):
    """True/False si el cuerpo del POST contiene el marcador; None si no se pudo leer."""
    try:
        data = req.post_data
    except Exception:
        try:
            raw = req.post_data_buffer
            data = raw.decode("utf-8", "ignore") if raw else None
        except Exception:
            data = None
    if data is None:
        return None
    return marker in data


def _watch_network(page, marker: str = "") -> dict:
    # ok/bad: POST de mensaje que lleva NUESTRO marcador (confirmacion real del servidor).
    # Teams tambien publica en .../messages avisos de control («escribiendo…»); esos se ignoran.
    # ok_unknown: 2xx a .../messages cuyo cuerpo no se pudo leer (se verifica luego en pantalla).
    net = {"ok": [], "bad": [], "ok_unknown": [], "control": 0, "posts": [], "failed": 0, "errors": [], "ws": []}
    noise = ("browser.events.data.microsoft.com", "OneCollector", "events.data", "clarity.ms")

    def short(url):
        u = urlparse(url)
        return f"{u.hostname}{u.path[:60]}"

    def on_response(r):
        try:
            if r.status >= 400 and not any(n in r.url for n in noise):
                net["errors"].append(f"{r.request.method} {short(r.url)} → HTTP {r.status}")
            if r.request.method != "POST":
                return
            u = urlparse(r.url)
            net["posts"].append(f"{u.hostname}{u.path[:70]} → {r.status}")
            if _MSG_POST.search(r.url):
                has = _body_has(r.request, marker) if marker else None
                good = 200 <= r.status < 300
                if has is False:
                    net["control"] += 1          # aviso de «escribiendo…» u otro mensaje de control
                    return
                if has is None:
                    if good:
                        net["ok_unknown"].append(time.time())
                    else:
                        net["bad"].append(r.status)
                    return
                (net["ok"] if good else net["bad"]).append(r.status)
                _say(f"Teams respondió HTTP {r.status} al envío del mensaje (ref. {marker})")
        except Exception:
            pass

    def on_failed(req):
        try:
            if not any(n in req.url for n in noise):
                net["errors"].append(f"{req.method} {short(req.url)} → falló: {req.failure}")
            if req.method == "POST" and _MSG_POST.search(req.url) and _body_has(req, marker) is not False:
                net["failed"] += 1
                _say(f"Falló la petición de envío: {req.failure}")
        except Exception:
            pass

    def on_ws(ws):
        try:
            net["ws"].append(f"abierto {short(ws.url)}")
            ws.on("close", lambda *_: net["ws"].append(f"cerrado {short(ws.url)}"))
            ws.on("socketerror", lambda e: net["ws"].append(f"error {short(ws.url)}: {str(e)[:60]}"))
        except Exception:
            pass

    page.on("websocket", on_ws)
    page.on("response", on_response)
    page.on("requestfailed", on_failed)
    return net


def _send_once(pw, chat_url, chat_name, lines, marker, headless, creds=None) -> dict:
    ctx = _launch(pw, headless)
    page = None
    try:
        page = ctx.pages[0] if ctx.pages else ctx.new_page()
        page.set_default_timeout(20000)
        ok, code, msg = open_target(page, chat_url, chat_name)
        if not ok and code == SESSION_EXPIRED and creds:
            ok2, code2, msg2 = _auto_login(page, creds)
            if ok2:
                save_cookies(ctx)
                ok, code, msg = open_target(page, chat_url, chat_name)
            else:
                ok, code, msg = False, code2, msg2
        if not ok:
            return {"ok": False, "verified": False, "code": code, "error": msg, "proof": _proof(page, "fail-" + marker)}
        _type_message(page, lines)
        if marker not in _composer_text(page):
            return {"ok": False, "verified": False, "code": ERROR, "error": "El texto no quedó escrito en el cuadro de mensaje.",
                    "proof": _proof(page, "fail-" + marker)}
        net = _watch_network(page, marker)
        _submit(page)
        _say(f"Esperando la confirmación de Teams (máx. {int(VERIFY_TIMEOUT_S)} s)…")
        end = time.time() + VERIFY_TIMEOUT_S
        while time.time() < end and not net["ok"] and not net["bad"] and not net["failed"]:
            if net["ok_unknown"] and time.time() - net["ok_unknown"][0] > 5:
                break  # 2xx sin cuerpo legible: se comprueba en pantalla
            page.wait_for_timeout(500)  # (no time.sleep: Playwright solo procesa eventos de red dentro de sus llamadas)
        if net["bad"] or net["failed"] or not (net["ok"] or net["ok_unknown"]):
            if net["bad"]:
                why = f"Teams rechazó el envío (HTTP {net['bad'][-1]}). Revisa que la cuenta pueda escribir en este chat/reunión."
            elif net["failed"]:
                why = "No hubo conexión con el servicio de mensajes de Teams al enviar."
            else:
                why = ("El mensaje se escribió pero Teams no confirmó el envío: queda pendiente (círculo hueco) en el navegador. "
                       "No se da por entregado.")
            _say("Peticiones POST observadas: " + ("; ".join(net["posts"][-6:]) or "ninguna"))
            _say("Errores de red durante la carga/envío: " + ("; ".join(list(dict.fromkeys(net["errors"]))[:8]) or "ninguno"))
            _say("WebSockets (conexión en tiempo real de Teams): " + ("; ".join(net["ws"][:6]) or "NINGUNO abierto"))
            return {"ok": False, "verified": False, "code": NOT_DELIVERED, "error": why, "proof": _proof(page, "fail-" + marker)}

        server_ok = bool(net["ok"])  # el servidor guardo un mensaje que contiene NUESTRA referencia
        if server_ok:
            _say("Teams confirmó que guardó el mensaje (HTTP 2xx con la referencia). Buscándolo en el chat…")
        else:
            _say("Teams respondió 2xx pero no se pudo leer el envío; se comprueba en el chat…")
        state = _wait_delivered(page, marker, min(VERIFY_TIMEOUT_S, 20) if server_ok else VERIFY_TIMEOUT_S)
        if state == "absent" and not server_ok:
            # Sin confirmacion del servidor: recargar una vez por si la lista de mensajes no se refresco
            _say("No se ve todavía. Recargando el chat…")
            page.reload(wait_until="domcontentloaded", timeout=NAV_TIMEOUT_MS)
            if _wait_ready(page, NAV_TIMEOUT_MS) == "ready":
                state = _wait_delivered(page, marker, VERIFY_TIMEOUT_S)

        if state == "failed" and not server_ok:
            return {"ok": False, "verified": False, "code": NOT_DELIVERED, "error": "Teams mostró el mensaje como no enviado.",
                    "proof": _proof(page, "fail-" + marker)}
        if state == "delivered" or server_ok:
            save_cookies(ctx)
            if state == "delivered":
                how, proof = "confirmado por el servidor de Teams y visible en el chat", _proof(page, marker)
            else:
                # Entregado (lo dice el servidor), pero la interfaz no lo mostro: se guarda HTML para revisar selectores
                how, proof = "confirmado por el servidor de Teams (no se localizó en pantalla)", _proof(page, "fail-ui-" + marker)
                log.info("Teams: ref %s confirmada por el servidor pero no localizada en la interfaz (evidencia: %s)", marker, proof)
            _say("✔ " + how[0].upper() + how[1:] + ".")
            return {"ok": True, "verified": True, "code": OK, "error": "", "marker": marker, "proof": proof,
                    "how": how, "chat": _title_text(page)[:120]}
        diag = (f"v{TB_VERSION}; POST 2xx sin cuerpo legible={len(net['ok_unknown'])}, control={net['control']}; "
                f"POST vistos: {'; '.join(net['posts'][-4:]) or 'ninguno'}")
        log.warning("Teams: ref %s no localizada. %s", marker, diag)
        return {"ok": False, "verified": False, "code": NOT_DELIVERED,
                "error": "El mensaje no apareció en el chat después de enviarlo. [" + diag + "]",
                "proof": _proof(page, "fail-" + marker)}
    finally:
        with contextlib.suppress(Exception):
            ctx.close()


def send_message(chat_url: str, chat_name: str, lines, marker: str = None, headless: bool = None, progress=None,
                profile: str = "", creds: dict = None) -> dict:
    """
    Envia `lines` al chat/canal y VERIFICA que llegó.
    Devuelve {'ok','verified','code','error','marker','proof','attempts'}. Nunca lanza.
    """
    marker = marker or new_marker()
    _tl.cb, _tl.t0 = progress, time.time()
    _say(f"Verificador de Teams v{TB_VERSION} — Python: {sys.executable}")
    set_profile(profile)
    headless = HEADLESS if headless is None else headless
    base = {"ok": False, "verified": False, "marker": marker, "proof": "", "attempts": 0}
    if not (chat_url or chat_name):
        return {**base, "code": NO_TARGET, "error": "Falta el enlace o el nombre del chat/canal de Teams."}
    if chat_url and not valid_chat_url(chat_url):
        return {**base, "code": NO_TARGET, "error": "El enlace del chat debe ser https://teams.microsoft.com/… (copiado desde Teams)."}
    ready, why = playwright_ready()
    if not ready:
        return {**base, "code": NO_PLAYWRIGHT, "error": why}
    if not (profile_dir().exists() and any(profile_dir().iterdir())):
        return {**base, "code": SESSION_EXPIRED,
                "error": "No hay sesión de Teams guardada para esta cuenta. Ejecuta una vez: " + login_hint()}
    sync_playwright, PWTimeout, PWError = _import_playwright()
    body = prepare_lines(lines, marker)

    with profile_lock() as got:
        if not got:
            return {**base, "code": BUSY, "error": "Otro proceso está usando la sesión de Teams; se reintentará en el próximo envío."}
        last = {**base, "code": ERROR, "error": "sin intentos"}
        for attempt in range(1, MAX_ATTEMPTS + 1):
            _say(f"Intento {attempt} de {MAX_ATTEMPTS}")
            try:
                with sync_playwright() as pw:
                    res = _send_once(pw, chat_url, chat_name, body, marker, headless, creds)
            except PWTimeout:
                res = {**base, "code": NETWORK, "error": "Teams tardó demasiado en responder."}
            except RuntimeError as e:
                if str(e).startswith("NO_BROWSER:"):
                    return {**base, "attempts": attempt, "code": NO_BROWSER, "error": str(e)[len("NO_BROWSER:"):].strip()}
                res = {**base, "code": ERROR, "error": f"RuntimeError: {str(e)[:150]}"}
            except PWError as e:
                msg = str(e)
                if _missing_browser(msg):
                    return {**base, "attempts": attempt, "code": NO_BROWSER,
                            "error": f"No se encontró Chromium en {CHROMIUM_PATH or _missing_path(msg)} "
                                     "(revisa SAAF_CHROMIUM_PATH en saaf.env o ejecuta playwright install chromium)."}
                if "ERR_" in msg or "net::" in msg:
                    res = {**base, "code": NETWORK, "error": "Sin conexión con Teams (" + msg.split("net::")[-1][:40] + ")."}
                else:
                    res = {**base, "code": ERROR, "error": f"Error del navegador: {msg.splitlines()[0][:150]}"}
            except Exception as e:  # noqa
                res = {**base, "code": ERROR, "error": f"{e.__class__.__name__}: {str(e)[:120]}"}
            res["attempts"] = attempt
            _say(("✔ Entregado y verificado." if res["ok"] else f"✖ {res.get('error')} [{res.get('code')}]"))
            res.setdefault("marker", marker)
            last = res
            if res["ok"]:
                break
            # Sesion caducada, destino equivocado o sin permiso: reintentar no sirve
            # NOT_DELIVERED tampoco se reintenta: un mensaje pendiente se reenvia solo mas tarde y duplicaria el reporte
            if res["code"] in (SESSION_EXPIRED, TARGET_NOT_FOUND, WRONG_CHAT, COMPOSER_NOT_FOUND, NO_BROWSER, NOT_DELIVERED,
                               MFA_REQUIRED, BAD_CREDENTIALS):
                break
            time.sleep(min(5 * attempt, 15))
    log.info("Teams: destino=%s ok=%s verificado=%s código=%s intentos=%s ref=%s",
             chat_name or "(enlace)", last["ok"], last["verified"], last["code"], last["attempts"], marker)
    return last


# ------------------------------------------------------------------
# Estado de la sesion (para la interfaz y el aviso de caducidad)
# ------------------------------------------------------------------
def session_status(chat_url: str = "", headless: bool = True, profile: str = "", creds: dict = None) -> dict:
    """{'state': 'ok'|'expired'|'none'|'busy'|'error', 'message'}  (no escribe nada en Teams)."""
    set_profile(profile)
    ready, why = playwright_ready()
    if not ready:
        return {"state": "error", "message": why}
    if not (profile_dir().exists() and any(profile_dir().iterdir())):
        return {"state": "none", "message": "Aún no hay sesión de Teams guardada para esta cuenta: " + login_hint()}
    sync_playwright, PWTimeout, PWError = _import_playwright()
    with profile_lock(wait_s=5) as got:
        if not got:
            return {"state": "busy", "message": "La sesión se está usando en este momento."}
        try:
            with sync_playwright() as pw:
                ctx = _launch(pw, headless)
                try:
                    page = ctx.pages[0] if ctx.pages else ctx.new_page()
                    page.goto(chat_url if chat_url and valid_chat_url(chat_url) else home_url(chat_url),
                              wait_until="domcontentloaded", timeout=NAV_TIMEOUT_MS)
                    st = _wait_ready(page, NAV_TIMEOUT_MS)
                    if st == "login" and creds:
                        ok2, code2, msg2 = _auto_login(page, creds)
                        if not ok2:
                            return {"state": "expired", "message": msg2}
                        st = "ready"
                    if st == "ready":
                        save_cookies(ctx)
                finally:
                    with contextlib.suppress(Exception):
                        ctx.close()
        except Exception as e:  # noqa
            return {"state": "error", "message": f"{e.__class__.__name__}: {str(e)[:120]}"}
    if st == "ready":
        return {"state": "ok", "message": "Sesión de Teams activa."}
    if st == "login":
        return {"state": "expired", "message": "La sesión de Teams caducó: " + login_hint()}
    return {"state": "error", "message": "Teams no terminó de cargar."}