from flask import Flask, render_template, request
import sqlite3

app = Flask(__name__)

# Función para validar el usuario en la base de datos
def validar_usuario_db(username, password):
    conn = sqlite3.connect('usuarios.db')
    cursor = conn.cursor()

    # Buscar el usuario en la base de datos
    cursor.execute("SELECT password FROM usuarios WHERE username = ?", (username,))
    resultado = cursor.fetchone()

    conn.close()

    if resultado:
        password_db = resultado[0]
        # Comparar el password enviado con el de la base de datos
        return password_db == password
    return False

# Ruta para mostrar la página de login
@app.route('/')
def login():
    return render_template('login.html')

# Ruta para procesar el formulario de login (método POST)
@app.route('/autenticar', methods=['POST'])
def autenticar():
    # Obtener los datos del formulario
    usuario = request.form['username']
    contrasena = request.form['password']

    # Validar el usuario y la contraseña en el backend
    if validar_usuario_db(usuario, contrasena):
        return render_template('resultado.html', mensaje="¡Autenticación correcta! ✅")
    else:
        return render_template('resultado.html', mensaje="Autenticación fallida. Usuario o contraseña incorrectos. ❌")

if __name__ == '__main__':
    app.run(debug=True)