import pytest
from app import app, sanitize_input
import database

@pytest.fixture
def client():
    app.config['TESTING'] = True
    app.config['SECRET_KEY'] = 'test_key'
    database.clear_db()
    database.init_db()
    
    # Crear un usuario admin para pruebas
    from werkzeug.security import generate_password_hash
    database.create_user('admin_test', generate_password_hash('adminpass'), 'admin')
    
    with app.test_client() as client:
        yield client

# --- PRUEBAS ACTIVIDAD 1 & 3: Validación de Entrada (XSS) ---
def test_xss_sanitization():
    # Simulamos una carga útil XSS
    malicious_input = "<script>alert('XSS')</script>"
    safe_output = sanitize_input(malicious_input)
    
    # Verificamos que los caracteres peligrosos han sido escapados
    assert "<script>" not in safe_output
    assert "&lt;script&gt;" in safe_output

def test_xss_in_login(client):
    malicious_username = "<svg/onload=alert(1)>"
    response = client.post('/login', data={'username': malicious_username, 'password': '123'})
    # La aplicación no debe fallar ni interpretar el tag, solo devolver credenciales inválidas
    assert response.status_code == 401

# --- PRUEBAS ACTIVIDAD 1 & 3: Inyección SQL (SQLi) ---
def test_sqli_login_attempt(client):
    # Simulamos un intento de bypass de autenticación clásico por SQLi
    sqli_username = "admin_test' OR '1'='1"
    response = client.post('/login', data={'username': sqli_username, 'password': 'wrongpassword'})
    
    # Debido a las consultas parametrizadas, esto debe ser tratado literalmente como un nombre de usuario,
    # el cual no existe o no coincidirá la contraseña.
    assert response.status_code == 401
    assert b"Credenciales inv" in response.data

# --- PRUEBAS ACTIVIDAD 2: Control de Acceso Basado en Roles (RBAC) ---
def test_rbac_admin_access_denied_for_normal_user(client):
    # 1. Registrar usuario normal
    client.post('/register', data={'username': 'normal_user', 'password': '123', 'role': 'user'})
    
    # 2. Iniciar sesión como usuario normal
    with client.session_transaction() as sess:
        sess['user'] = 'normal_user'
        sess['role'] = 'user'
        
    # 3. Intentar acceder al panel de administración
    response = client.get('/admin_panel')
    
    # 4. Verificar que el acceso es denegado (HTTP 403 Forbidden)
    assert response.status_code == 403
