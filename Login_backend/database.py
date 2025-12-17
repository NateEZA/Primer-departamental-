import sqlite3

def crear_db():
    conn = sqlite3.connect('usuarios.db')
    cursor = conn.cursor()

    # Crear la tabla de usuarios
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS usuarios (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT NOT NULL UNIQUE,
            password TEXT NOT NULL
        )
    ''')

    # Insertar un usuario de ejemplo (admin/1234)
    try:
        cursor.execute("INSERT INTO usuarios (username, password) VALUES (?, ?)", ('Nate', '1234'))
        conn.commit()
        print("Usuario 'admin' creado exitosamente.")
    except sqlite3.IntegrityError:
        print("El usuario 'admin' ya existe.")

    conn.close()

if __name__ == '__main__':
    crear_db()