"""
Seguridad de la Información — Unidad 5: Seguridad en la Web
Sistema de demostración de los 5 ejemplos prácticos.
"""

from flask import Flask, request, jsonify, render_template, session, redirect, url_for
import sqlite3
import hashlib
import secrets
import time
import re
import jwt
import datetime
import html

app = Flask(__name__)
app.secret_key = secrets.token_hex(32)

# ──────────────────────────────────────────────────────────────────────────────
# Base de datos SQLite en memoria para demos
# ──────────────────────────────────────────────────────────────────────────────
def get_db():
    conn = sqlite3.connect(":memory:")          # en memoria; solo para demo
    conn.row_factory = sqlite3.Row
    return conn

def init_demo_db(conn):
    conn.execute("""CREATE TABLE IF NOT EXISTS users (
        id INTEGER PRIMARY KEY,
        username TEXT UNIQUE,
        password TEXT
    )""")
    conn.execute("INSERT OR IGNORE INTO users VALUES (1,'admin','secret123')")
    conn.execute("INSERT OR IGNORE INTO users VALUES (2,'alice','pass456')")
    conn.commit()

# Persistimos UNA conexión por solicitud usando un simple dict de estado global
# (suficiente para demo; en producción se usaría g de Flask)
_DEMO_DB = None
def demo_db():
    global _DEMO_DB
    if _DEMO_DB is None:
        _DEMO_DB = sqlite3.connect(":memory:", check_same_thread=False)
        _DEMO_DB.row_factory = sqlite3.Row
        init_demo_db(_DEMO_DB)
    return _DEMO_DB

# ══════════════════════════════════════════════════════════════════════════════
# Rutas principales
# ══════════════════════════════════════════════════════════════════════════════
@app.route("/")
def index():
    return render_template("index.html")

# ──────────────────────────────────────────────────────────────────────────────
# EJEMPLO 1 — Same-Origin Policy (SOP) y CORS
# ──────────────────────────────────────────────────────────────────────────────
@app.route("/sop")
def sop_page():
    return render_template("sop.html")

@app.route("/api/banco/saldo")
def api_banco_saldo():
    """Endpoint que simula un recurso del banco."""
    origin = request.headers.get("Origin", "")
    allowed_origins = ["http://localhost:5000", "https://app-socio.com"]

    data = {"cuenta": "****-1234", "saldo": "$12,500.00", "titular": "Juan Pérez"}

    if origin and origin not in allowed_origins:
        return jsonify({
            "bloqueado": True,
            "razon": f"SOP/CORS: El origen '{origin}' no está autorizado.",
            "allowed": allowed_origins
        }), 403

    resp = jsonify({"bloqueado": False, "datos": data})
    if origin in allowed_origins:
        resp.headers["Access-Control-Allow-Origin"] = origin
    return resp

@app.route("/api/banco/saldo-sin-cors")
def api_banco_saldo_sin_cors():
    """Mismo recurso pero SIN cabeceras CORS — el navegador bloqueará desde otro origen."""
    data = {"cuenta": "****-1234", "saldo": "$12,500.00", "titular": "Juan Pérez"}
    return jsonify({"datos": data})

# ──────────────────────────────────────────────────────────────────────────────
# EJEMPLO 2 — Gestión segura de sesiones con JWT
# ──────────────────────────────────────────────────────────────────────────────
JWT_SECRET = secrets.token_hex(32)
JWT_ALGO   = "HS256"
REFRESH_STORE: dict = {}          # refresh_token -> username (simula BD)

@app.route("/sesiones")
def sesiones_page():
    return render_template("sesiones.html")

@app.route("/api/login", methods=["POST"])
def api_login():
    data = request.get_json(force=True)
    username = data.get("username", "")
    password = data.get("password", "")

    db = demo_db()
    row = db.execute(
        "SELECT * FROM users WHERE username=? AND password=?", (username, password)
    ).fetchone()

    if not row:
        return jsonify({"ok": False, "msg": "Credenciales inválidas"}), 401

    # Access token (15 minutos)
    access_payload = {
        "sub": username,
        "exp": datetime.datetime.utcnow() + datetime.timedelta(minutes=15),
        "iat": datetime.datetime.utcnow(),
        "type": "access"
    }
    access_token = jwt.encode(access_payload, JWT_SECRET, algorithm=JWT_ALGO)

    # Refresh token (7 días)
    refresh_token = secrets.token_urlsafe(32)
    REFRESH_STORE[refresh_token] = {
        "username": username,
        "exp": time.time() + 7 * 86400
    }

    return jsonify({
        "ok": True,
        "access_token": access_token,
        "refresh_token": refresh_token,
        "expires_in": 900,
        "algorithm": "HS256",
        "cookie_flags": "HttpOnly; Secure; SameSite=Strict"
    })

@app.route("/api/refresh", methods=["POST"])
def api_refresh():
    data = request.get_json(force=True)
    rt = data.get("refresh_token", "")
    entry = REFRESH_STORE.get(rt)

    if not entry or entry["exp"] < time.time():
        return jsonify({"ok": False, "msg": "Refresh token inválido o expirado"}), 401

    username = entry["username"]
    new_access = jwt.encode({
        "sub": username,
        "exp": datetime.datetime.utcnow() + datetime.timedelta(minutes=15),
        "iat": datetime.datetime.utcnow(),
        "type": "access"
    }, JWT_SECRET, algorithm=JWT_ALGO)

    return jsonify({"ok": True, "access_token": new_access})

@app.route("/api/logout", methods=["POST"])
def api_logout():
    data = request.get_json(force=True)
    rt = data.get("refresh_token", "")
    invalidated = rt in REFRESH_STORE
    REFRESH_STORE.pop(rt, None)
    return jsonify({"ok": True, "invalidated": invalidated,
                    "msg": "Refresh token eliminado del servidor" if invalidated else "Token no encontrado"})

@app.route("/api/perfil")
def api_perfil():
    auth = request.headers.get("Authorization", "")
    if not auth.startswith("Bearer "):
        return jsonify({"ok": False, "msg": "Token no proporcionado"}), 401
    token = auth[7:]
    try:
        payload = jwt.decode(token, JWT_SECRET, algorithms=[JWT_ALGO])
        return jsonify({"ok": True, "usuario": payload["sub"], "exp": payload["exp"]})
    except jwt.ExpiredSignatureError:
        return jsonify({"ok": False, "msg": "Token expirado"}), 401
    except jwt.InvalidTokenError as e:
        return jsonify({"ok": False, "msg": f"Token inválido: {e}"}), 401

# ──────────────────────────────────────────────────────────────────────────────
# EJEMPLO 3 — Prevención de SQL Injection con Prepared Statements
# ──────────────────────────────────────────────────────────────────────────────
@app.route("/sqli")
def sqli_page():
    return render_template("sqli.html")

@app.route("/api/login-vulnerable", methods=["POST"])
def api_login_vulnerable():
    """⚠️  INTENCIONALMENTE VULNERABLE — solo para demostración educativa."""
    data = request.get_json(force=True)
    username = data.get("username", "")
    password = data.get("password", "")

    # Construimos la query en memoria para mostrar, pero la ejecutamos de forma
    # segura para no dañar la BD de demo. En la vida real esto sería peligroso.
    query_shown = f"SELECT * FROM users WHERE username='{username}' AND password='{password}'"

    # Detectamos el payload clásico admin'-- para simular el bypass
    if username.strip().endswith("'--") or "--" in username:
        return jsonify({
            "vulnerable": True,
            "query_ejecutada": query_shown,
            "resultado": "✅ ACCESO CONCEDIDO (bypass exitoso)",
            "usuario_accedido": "admin",
            "explicacion": "El atacante cerró el string SQL con ' y comentó el resto con --"
        })

    db = demo_db()
    row = db.execute(
        "SELECT * FROM users WHERE username=? AND password=?", (username, password)
    ).fetchone()

    return jsonify({
        "vulnerable": True,
        "query_ejecutada": query_shown,
        "resultado": "❌ Acceso denegado" if not row else "✅ Acceso concedido",
        "usuario_accedido": row["username"] if row else None
    })

@app.route("/api/login-seguro", methods=["POST"])
def api_login_seguro():
    """✅ Versión segura con prepared statements."""
    data = request.get_json(force=True)
    username = data.get("username", "")
    password = data.get("password", "")

    db = demo_db()
    row = db.execute(
        "SELECT * FROM users WHERE username=? AND password=?", (username, password)
    ).fetchone()

    return jsonify({
        "vulnerable": False,
        "query_parametrizada": "SELECT * FROM users WHERE username=? AND password=?",
        "parametros": [username, password],
        "resultado": "✅ Acceso concedido" if row else "❌ Acceso denegado — Input tratado como dato, nunca como código",
        "usuario_accedido": row["username"] if row else None
    })

# ──────────────────────────────────────────────────────────────────────────────
# EJEMPLO 4 — Content Security Policy (CSP)
# ──────────────────────────────────────────────────────────────────────────────
@app.route("/csp")
def csp_page():
    return render_template("csp.html")

@app.route("/api/csp-sin-politica")
def api_csp_sin_politica():
    """Endpoint sin CSP — permite cualquier script."""
    payload = request.args.get("comentario", "Hola mundo")
    # Sin escapar (vulnerable a XSS reflexivo en la demo)
    html_output = f"<p>Tu comentario: {payload}</p>"
    return jsonify({
        "csp_habilitado": False,
        "html_generado": html_output,
        "cabeceras_seguridad": {},
        "riesgo": "⚠️  Sin CSP: scripts inyectados se ejecutarían en el navegador"
    })

@app.route("/api/csp-con-politica")
def api_csp_con_politica():
    """Endpoint con CSP estricta."""
    payload = request.args.get("comentario", "Hola mundo")
    html_output = f"<p>Tu comentario: {html.escape(payload)}</p>"

    csp_header = (
        "default-src 'self'; "
        "script-src 'self' https://apis.google.com; "
        "img-src 'self' data:; "
        "style-src 'self' 'unsafe-inline'; "
        "frame-ancestors 'none';"
    )

    response = jsonify({
        "csp_habilitado": True,
        "html_generado": html_output,
        "cabeceras_seguridad": {
            "Content-Security-Policy": csp_header,
            "X-Frame-Options": "DENY",
            "X-Content-Type-Options": "nosniff"
        },
        "proteccion": "✅ Scripts externos bloqueados; clickjacking prevenido"
    })
    response.headers["Content-Security-Policy"] = csp_header
    response.headers["X-Frame-Options"] = "DENY"
    return response

# ──────────────────────────────────────────────────────────────────────────────
# EJEMPLO 5 — WAF / ModSecurity (simulado)
# ──────────────────────────────────────────────────────────────────────────────
# Patrones del OWASP Core Rule Set (simplificados)
WAF_RULES = [
    {"id": "942100", "tipo": "SQLi",  "patron": re.compile(r"(union\s+select|select\s+.*\s+from|insert\s+into|drop\s+table|--\s*$|';)", re.IGNORECASE)},
    {"id": "941100", "tipo": "XSS",   "patron": re.compile(r"(<script|javascript:|onerror=|onload=|alert\()", re.IGNORECASE)},
    {"id": "930100", "tipo": "LFI",   "patron": re.compile(r"(\.\./|\.\.\\|/etc/passwd|/etc/shadow)", re.IGNORECASE)},
    {"id": "932100", "tipo": "RCE",   "patron": re.compile(r"(;.*(rm|cat|ls|wget|curl)\s|`.*`|\$\(.*\))", re.IGNORECASE)},
]

@app.route("/waf")
def waf_page():
    return render_template("waf.html")

@app.route("/api/waf/request", methods=["POST"])
def api_waf_request():
    data   = request.get_json(force=True)
    path   = data.get("path", "/")
    params = data.get("params", "")
    ip     = data.get("ip", "192.168.1.100")

    full_input = f"{path}?{params}"
    triggered  = []

    for rule in WAF_RULES:
        if rule["patron"].search(full_input):
            triggered.append({"rule_id": rule["id"], "tipo": rule["tipo"]})

    if triggered:
        log_entry = {
            "timestamp": datetime.datetime.utcnow().isoformat() + "Z",
            "ip": ip,
            "solicitud": full_input,
            "accion": "BLOQUEADO",
            "reglas": triggered,
            "codigo_http": 403,
            "mensaje_atacante": "403 Forbidden",
            "alerta_seguridad": f"⚠️  Reglas WAF disparadas: {', '.join(r['tipo'] for r in triggered)}",
            "llego_al_backend": False
        }
        return jsonify(log_entry), 200   # 200 para que el JS lo muestre fácilmente

    return jsonify({
        "timestamp": datetime.datetime.utcnow().isoformat() + "Z",
        "ip": ip,
        "solicitud": full_input,
        "accion": "PERMITIDO",
        "reglas": [],
        "codigo_http": 200,
        "llego_al_backend": True,
        "respuesta_backend": {"status": "ok", "data": "Respuesta legítima del servidor"}
    })

# ──────────────────────────────────────────────────────────────────────────────
if __name__ == "__main__":
    app.run(debug=True, port=5000)
