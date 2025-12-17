import sqlite3
import secrets
import os # Necesario para verificar si el archivo de DB existe
from flask import Flask, render_template, request, redirect, url_for, make_response, g
from werkzeug.security import generate_password_hash, check_password_hash

# --- Configuración Inicial ---
app = Flask(__name__)
# Genera una clave segura (RNF Seguridad)
app.secret_key = secrets.token_hex(16) 
DATABASE = 'database.db'

# --- Funciones de Base de Datos (SQLite) ---

def get_db():
    """Obtiene la conexión a la base de datos.
    Usa 'g' para reutilizar la conexión durante una solicitud."""
    db = getattr(g, '_database', None)
    if db is None:
        db = g._database = sqlite3.connect(DATABASE)
        db.row_factory = sqlite3.Row
    return db

def close_db(e=None):
    """Cierra la conexión a la base de datos al finalizar la solicitud."""
    db = g.pop('_database', None)
    if db is not None:
        db.close()

def init_db():
    """Inicializa la DB, crea las tablas y el usuario inicial."""
    db = get_db()
    with app.open_resource('schema.sql', mode='r') as f:
        db.cursor().executescript(f.read())
    
    # Usuario Inicial (contraseña: 'secure_pass')
    hashed_password = generate_password_hash('secure_pass', method='pbkdf2:sha256')
    
    # Insertar el usuario 'admin' si no existe
    # NOTA: En un proyecto real, esto se manejaría con migraciones de DB.
    try:
        db.execute(
            "INSERT INTO users (username, password_hash, role) VALUES (?, ?, ?)",
            ('admin', hashed_password, 'administrador')
        )
        db.commit()
    except sqlite3.IntegrityError:
        # El usuario ya existe, no hacemos nada.
        pass

def init_app(app):
    """Función para inicializar la DB al iniciar el servidor."""
    # Registra la función para cerrar la DB al finalizar el contexto de la aplicación
    app.teardown_appcontext(close_db)
    
    # Solo inicializamos la DB si el archivo no existe para evitar recrear tablas
    if not os.path.exists(DATABASE):
        with app.app_context():
            init_db()


# --- Decorador de Seguridad (Manejo de Sesiones) ---

def login_required(f):
    """Verifica si existe un token de sesión válido en las cookies."""
    def decorated_function(*args, **kwargs):
        # 1. Obtener el token de la cookie
        session_token = request.cookies.get('session_token')
        
        if not session_token:
            return redirect(url_for('login')) # No hay token, redirigir a login

        # 2. Buscar el token en la Base de Datos (RNF Control de Acceso)
        db = get_db()
        user_record = db.execute(
            'SELECT * FROM sessions WHERE token = ?', (session_token,)
        ).fetchone()

        if user_record:
            # Token encontrado y válido.
            return f(*args, **kwargs)
        else:
            # Token inválido o expirado.
            return redirect(url_for('login'))
    
    decorated_function.__name__ = f.__name__
    return decorated_function


# --- Rutas de la Aplicación ---

@app.route('/login', methods=['GET', 'POST'])
def login():
    if request.method == 'GET':
        return render_template('login.html', error=None)

    # Lógica de Validación de Backend (POST)
    username = request.form['username']
    password = request.form['password']

    db = get_db()
    user_record = db.execute(
        'SELECT id, password_hash FROM users WHERE username = ?', (username,)
    ).fetchone()

    # 1. Validación de Credenciales (Contraseña en Backend - RNF Seguridad)
    if user_record and check_password_hash(user_record['password_hash'], password):
        user_id = user_record['id']
        
        # 2. Generación del Token de Sesión
        session_token = secrets.token_urlsafe(32)
        
        # 3. Almacenar el token en la DB
        # Esto implementa el "manejo de sesiones a través de un token"
        db.execute(
            'INSERT INTO sessions (user_id, token) VALUES (?, ?)', 
            (user_id, session_token)
        )
        db.commit()

        # 4. Crear la Respuesta y Establecer la Cookie
        response = make_response(redirect(url_for('admin_dashboard')))
        response.set_cookie(
            'session_token', 
            session_token, 
            httponly=True,   # RNF Seguridad: Previene XSS
            secure=False,    # Usar True en producción con HTTPS
            samesite='Lax',  
            max_age=3600     # Expira en 1 hora (Manejo de Sesiones)
        )
        return response
    else:
        # Error de autentificación (RNF Seguridad)
        return render_template('login.html', error="Usuario o contraseña incorrectos.")

@app.route('/logout')
def logout():
    session_token = request.cookies.get('session_token')
    
    # 1. Eliminar el token de la Base de Datos (Destrucción de sesión)
    if session_token:
        db = get_db()
        db.execute('DELETE FROM sessions WHERE token = ?', (session_token,))
        db.commit()

    # 2. Eliminar la cookie
    response = make_response(redirect(url_for('login')))
    response.set_cookie('session_token', '', expires=0)
    
    return response

@app.route('/admin_dashboard')
@login_required # La página está protegida por el token de sesión
def admin_dashboard():
    """Ejemplo de página protegida para el Administrador."""
    return render_template('admin_dashboard.html', username="Administrador")

@app.route('/')
def index():
    """Ruta de inicio, redirige al login si no hay sesión."""
    if request.cookies.get('session_token'):
        return redirect(url_for('admin_dashboard'))
    return redirect(url_for('login'))

# --- Ejecución Principal ---

if __name__ == '__main__':
    # Inicializa la base de datos *antes* de correr la aplicación
    init_app(app) 
    # Ejecuta el servidor Flask
    app.run(debug=True)