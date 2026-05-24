import sqlite3
import os

DB_PATH = 'safevault.db'

def get_db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn

def init_db():
    db = get_db()
    # Esquema de la base de datos
    db.execute('''
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            password TEXT NOT NULL,
            role TEXT NOT NULL
        )
    ''')
    db.commit()

# --- ACTIVIDAD 1 & 3: Consultas Parametrizadas (Prevención SQLi) ---
def create_user(username, password, role):
    db = get_db()
    # El uso de '?' previene que la entrada del usuario sea interpretada como código SQL
    db.execute('INSERT INTO users (username, password, role) VALUES (?, ?, ?)', (username, password, role))
    db.commit()

def get_user(username):
    db = get_db()
    # Consulta segura usando marcadores de posición '?'
    return db.execute('SELECT * FROM users WHERE username = ?', (username,)).fetchone()

# Función auxiliar para tests
def clear_db():
    if os.path.exists(DB_PATH):
        os.remove(DB_PATH)
