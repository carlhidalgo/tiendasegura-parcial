"""
TiendaSegura - Aplicación web CORREGIDA (Segura)
OCY1102 Ciberseguridad en Desarrollo - Evaluación Parcial 3 - Duoc UC
"""
import json
import logging
import os
import re
import sqlite3
import subprocess
from urllib.parse import urlparse

import requests
from flask import Flask, g, make_response, redirect, render_template_string, request, session
from prometheus_client import Counter
from prometheus_flask_exporter import PrometheusMetrics
from werkzeug.security import check_password_hash, generate_password_hash

app = Flask(__name__)

# ---------------------------------------------------------------------------
# Configuración SEGURA
# ---------------------------------------------------------------------------
# CORRECCIÓN 1: SECRET_KEY desde variable de entorno
app.config["SECRET_KEY"] = os.environ.get("SECRET_KEY", "change-me-in-production")
# CORRECCIÓN 2: Cookie HttpOnly activada
app.config["SESSION_COOKIE_HTTPONLY"] = True
# CORRECCIÓN 3: Cookie Secure (HTTPS)
app.config["SESSION_COOKIE_SECURE"] = True
# CORRECCIÓN 4: DEBUG desde variable de entorno
app.config["DEBUG"] = os.environ.get("FLASK_DEBUG", "0") == "1"

DB_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "data", "tienda.db")
FACTURAS_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "data", "facturas")

# CORRECCIÓN 5: Credenciales admin desde variables de entorno
ADMIN_USER = os.environ.get("ADMIN_USER", "admin")
ADMIN_PASS = os.environ.get("ADMIN_PASS", "admin123")
# CORRECCIÓN 6: API key desde variable de entorno
API_KEY_PAGOS = os.environ.get("API_KEY_PAGOS", "")

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
log = logging.getLogger("tiendasegura")

metrics = PrometheusMetrics(app)
metrics.info("tiendasegura_info", "Información de la aplicación", version="1.0.0")
LOGIN_OK = Counter("tiendasegura_login_exitoso_total", "Logins exitosos")
LOGIN_FAIL = Counter("tiendasegura_login_fallido_total", "Logins fallidos")


def get_db():
    if "db" not in g:
        g.db = sqlite3.connect(DB_PATH)
        g.db.row_factory = sqlite3.Row
    return g.db


@app.teardown_appcontext
def close_db(_exc):
    db = g.pop("db", None)
    if db is not None:
        db.close()


def hash_password(texto):
    """CORRECCIÓN 7: werkzeug (scrypt) en lugar de MD5."""
    return generate_password_hash(texto)


def verify_password(hashed, texto):
    return check_password_hash(hashed, texto)


def init_db():
    os.makedirs(FACTURAS_DIR, exist_ok=True)
    conn = sqlite3.connect(DB_PATH)
    c = conn.cursor()
    c.executescript("""
        DROP TABLE IF EXISTS usuarios;
        DROP TABLE IF EXISTS productos;
        DROP TABLE IF EXISTS comentarios;
        CREATE TABLE usuarios (id INTEGER PRIMARY KEY, usuario TEXT, password TEXT,
                               email TEXT, rut TEXT, tarjeta TEXT, rol TEXT);
        CREATE TABLE productos (id INTEGER PRIMARY KEY, nombre TEXT, precio INTEGER);
        CREATE TABLE comentarios (id INTEGER PRIMARY KEY, autor TEXT, texto TEXT);
    """)
    usuarios = [
        (1, ADMIN_USER, hash_password(ADMIN_PASS), "admin@tiendasegura.cl", "11.111.111-1", "4111111111111111", "admin"),
        (2, "jperez", hash_password("123456"), "jperez@correo.cl", "12.345.678-9", "5500000000000004", "cliente"),
        (3, "mgonzalez", hash_password("password"), "mgonzalez@correo.cl", "9.876.543-2", "340000000000009", "cliente"),
    ]
    c.executemany("INSERT INTO usuarios VALUES (?,?,?,?,?,?,?)", usuarios)
    productos = [(1,"Zapatilla Running",49990),(2,"Zapato Formal",59990),(3,"Sandalia Verano",19990),(4,"Bota Trekking",89990)]
    c.executemany("INSERT INTO productos VALUES (?,?,?)", productos)
    conn.commit()
    conn.close()
    for i in (1, 2, 3):
        with open(os.path.join(FACTURAS_DIR, f"factura_{i}.txt"), "w") as f:
            f.write(f"Factura N° {1000 + i} - TiendaSegura\n")


BASE = """
<!doctype html><html lang="es"><head><meta charset="utf-8"><title>TiendaSegura</title></head>
<body>
<h1>TiendaSegura</h1>
<nav><a href="/">Inicio</a> | <a href="/buscar">Buscar</a> | <a href="/comentarios">Comentarios</a> |
<a href="/diagnostico">Diagnóstico</a> | <a href="/preferencias">Preferencias</a> |
<a href="/vista-previa">Vista previa</a> | <a href="/login">Login</a> | <a href="/logout">Salir</a></nav>
<hr>
{{ contenido }}
</body></html>
"""


@app.route("/")
def inicio():
    usuario = session.get("usuario", "visitante")
    return pagina(f"<p>Bienvenido, {usuario}.</p><p>Tu tienda de calzado favorita.</p>")


@app.route("/health")
def health():
    return {"status": "ok"}


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "GET":
        return pagina("""<form method="post">
            Usuario: <input name="usuario"><br>
            Contraseña: <input name="password" type="password"><br>
            <button>Ingresar</button></form>""")
    usuario = request.form.get("usuario", "")
    password = request.form.get("password", "")
    # CORRECCIÓN 15: NO loguear credenciales
    log.info(f"Intento de login usuario={usuario}")
    # CORRECCIÓN 8: Consulta paramétrica (anti SQL Injection)
    fila = get_db().execute("SELECT * FROM usuarios WHERE usuario = ?", (usuario,)).fetchone()
    if fila and verify_password(fila["password"], password):
        LOGIN_OK.inc()
        session["usuario"] = fila["usuario"]
        session["id"] = fila["id"]
        session["rol"] = fila["rol"]
        resp = make_response(redirect(f"/perfil/{fila['id']}"))
        resp.set_cookie("recordar_usuario", fila["usuario"], httponly=True, secure=True)
        return resp
    LOGIN_FAIL.inc()
    return pagina("<p>Usuario o contraseña incorrecta.</p>"), 401


@app.route("/logout")
def logout():
    session.clear()
    return redirect("/")


@app.route("/perfil/<int:user_id>")
def perfil(user_id):
    fila = get_db().execute("SELECT * FROM usuarios WHERE id = ?", (user_id,)).fetchone()
    if not fila:
        return pagina("<p>No existe.</p>"), 404
    return pagina(
        f"<h2>Perfil de {fila['usuario']}</h2>"
        f"<p>Email: {fila['email']}</p><p>RUT: {fila['rut']}</p>"
        f"<p>Tarjeta: {fila['tarjeta']}</p><p>Rol: {fila['rol']}</p>"
        f"<p><a href='/factura?archivo=factura_{fila['id']}.txt'>Ver factura</a></p>"
    )


@app.route("/buscar")
def buscar():
    q = request.args.get("q", "")
    # CORRECCIÓN 8: Consulta paramétrica
    filas = get_db().execute("SELECT nombre, precio FROM productos WHERE nombre LIKE ?", (f"%{q}%",)).fetchall()
    items = "".join(f"<li>{f['nombre']} - ${f['precio']}</li>" for f in filas)
    return pagina(f"""<form><input name="q" value="{q}"><button>Buscar</button></form>
        <p>Resultados para: {q}</p><ul>{items}</ul>""")


@app.route("/comentarios", methods=["GET", "POST"])
def comentarios():
    db = get_db()
    if request.method == "POST":
        autor = request.form.get("autor", "anónimo")
        texto = request.form.get("texto", "")
        db.execute("INSERT INTO comentarios (autor, texto) VALUES (?, ?)", (autor, texto))
        db.commit()
    filas = db.execute("SELECT autor, texto FROM comentarios").fetchall()
    lista = "".join(f"<li><b>{f['autor']}</b>: {f['texto']}</li>" for f in filas)
    return pagina(f"""<form method="post">Nombre: <input name="autor"><br>
        Comentario: <textarea name="texto"></textarea><br><button>Publicar</button></form>
        <ul>{lista}</ul>""")


def pagina(html):
    return render_template_string(BASE, contenido=html)

@app.route("/diagnostico")
def diagnostico():
    host = request.args.get("host")
    if not host:
        return pagina('<form>Host a verificar: <input name="host"><button>Ping</button></form>')
    if not re.match(r'^[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}$', host) and not re.match(r'^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$', host):
        return pagina("<p>Host inválido.</p>"), 400
    opcion = "-n" if os.name == "nt" else "-c"
    try:
        salida = subprocess.run(["ping", opcion, "1", host], capture_output=True, text=True, timeout=10, shell=False)
    except subprocess.TimeoutExpired:
        return pagina("<p>Timeout.</p>"), 504
    return pagina(f"<pre>{salida.stdout}</pre>")


@app.route("/factura")
def factura():
    archivo = request.args.get("archivo", "")
    if not re.match(r'^factura_\d+\.txt$', archivo):
        return pagina("<p>Archivo no permitido.</p>"), 400
    ruta = os.path.join(FACTURAS_DIR, archivo)
    real_path = os.path.realpath(ruta)
    if not real_path.startswith(os.path.realpath(FACTURAS_DIR)):
        return pagina("<p>Acceso denegado.</p>"), 403
    try:
        with open(ruta) as fh:
            return pagina(f"<pre>{fh.read()}</pre>")
    except FileNotFoundError:
        return pagina("<p>No encontrada.</p>"), 404


@app.route("/preferencias", methods=["GET", "POST"])
def preferencias():
    if request.method == "POST":
        datos = request.form.get("datos", "")
        try:
            prefs = json.loads(datos)
        except (json.JSONDecodeError, TypeError):
            return pagina("<p>Datos inválidos (JSON esperado).</p>"), 400
        return pagina(f"<p>Preferencias: {prefs}</p>")
    ejemplo = json.dumps({"tema": "oscuro", "idioma": "es"})
    return pagina(f'<form method="post">Pega JSON:<textarea name="datos" cols="60">{ejemplo}</textarea><br><button>Importar</button></form>')


@app.route("/vista-previa")
def vista_previa():
    url = request.args.get("url", "")
    if not url:
        return pagina('<form>URL: <input name="url"><button>Ver</button></form>')
    try:
        parsed = urlparse(url)
        if parsed.scheme not in ("http", "https"):
            return pagina("<p>Use http/https.</p>"), 400
        h = parsed.hostname
        if h in ("localhost", "127.0.0.1", "0.0.0.0"):
            return pagina("<p>Host interno no permitido.</p>"), 403
        if h and re.match(r'^(10\.|172\.(1[6-9]|2\d|3[01])\.|192\.168\.)', h):
            return pagina("<p>Red privada no permitida.</p>"), 403
    except Exception:
        return pagina("<p>URL inválida.</p>"), 400
    try:
        r = requests.get(url, timeout=5, allow_redirects=False)
        return pagina(f"<p>Código {r.status_code}</p><pre>{r.text[:2000]}</pre>")
    except requests.RequestException as e:
        return pagina(f"<p>Error: {e}</p>"), 502


@app.route("/admin/usuarios")
def admin_usuarios():
    if session.get("rol") == "admin":
        filas = get_db().execute("SELECT id, usuario, email, rol FROM usuarios").fetchall()
        lista = "".join(f"<li>{dict(f)}</li>" for f in filas)
        return pagina(f"<h2>Usuarios</h2><ul>{lista}</ul>")
    return pagina("<p>Acceso denegado</p>"), 403


if __name__ == "__main__":
    init_db()
    app.run(host="127.0.0.1", port=5000, debug=os.environ.get("FLASK_DEBUG", "0") == "1")
