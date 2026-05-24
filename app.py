from flask import Flask, request, jsonify, session, abort
from werkzeug.security import generate_password_hash, check_password_hash
import database
import html

app = Flask(__name__)
app.secret_key = 'safevault_super_secret_key_for_development'

# --- ACTIVIDAD 1 & 3: Sanitización de Entradas (Prevención XSS) ---
def sanitize_input(data):
    if not data:
        return data
    # Convierte caracteres como < y > en secuencias seguras HTML (&lt;, &gt;)
    return html.escape(str(data).strip())

# --- ACTIVIDAD 2: Autenticación Segura y Hashing ---
@app.route('/register', methods=['POST'])
def register():
    username = sanitize_input(request.form.get('username'))
    password = request.form.get('password')
    role = request.form.get('role', 'user') # 'user' o 'admin'
    
    if not username or not password:
        return jsonify({"error": "Faltan datos"}), 400
        
    hashed_pw = generate_password_hash(password)
    try:
        database.create_user(username, hashed_pw, role)
        return jsonify({"message": "Usuario registrado exitosamente"}), 201
    except Exception as e:
        return jsonify({"error": "El usuario ya existe"}), 400

@app.route('/login', methods=['POST'])
def login():
    username = sanitize_input(request.form.get('username'))
    password = request.form.get('password')
    
    # --- ACTIVIDAD 1 & 3: Prevención SQLi usando consultas parametrizadas (ver database.py) ---
    user = database.get_user(username)
    
    if user and check_password_hash(user['password'], password):
        session['user'] = user['username']
        session['role'] = user['role']
        return jsonify({"message": "Inicio de sesión exitoso", "role": user['role']}), 200
        
    return jsonify({"error": "Credenciales inválidas"}), 401

@app.route('/logout', methods=['POST'])
def logout():
    session.clear()
    return jsonify({"message": "Sesión cerrada"}), 200

# --- ACTIVIDAD 2: Autorización Basada en Roles (RBAC) ---
@app.route('/admin_panel', methods=['GET'])
def admin_panel():
    if 'user' not in session:
        return jsonify({"error": "No autenticado"}), 401
    if session.get('role') != 'admin':
        abort(403) # Prohibido
        
    return jsonify({"message": f"Bienvenido al panel de administración, {session['user']}"}), 200

if __name__ == '__main__':
    database.init_db()
    app.run(debug=True)
