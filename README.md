# Proyecto SafeVault (Seguridad en Aplicaciones Web)

Este proyecto consolida las prácticas de codificación segura implementadas a lo largo de las 3 actividades del escenario "SafeVault".

## Características de Seguridad Implementadas:
1. **Prevención XSS (Actividad 1 y 3):** Función `sanitize_input()` usando `html.escape()` para neutralizar scripts maliciosos en formularios web.
2. **Prevención SQLi (Actividad 1 y 3):** Uso estricto de consultas parametrizadas (`?`) en `database.py` para separar el código SQL de los datos del usuario.
3. **Autenticación Segura (Actividad 2):** Cifrado de contraseñas utilizando `werkzeug.security` (basado en pbkdf2:sha256).
4. **Autorización RBAC (Actividad 2):** Control de acceso en la ruta `/admin_panel` verificando el rol del usuario en la sesión.
5. **Pruebas Automatizadas:** Suite de pruebas en `test_security.py` para simular ataques XSS, inyecciones SQL y comprobación de RBAC.

## Instrucciones para ejecutar:
1. Instalar dependencias: `pip install -r requirements.txt`
2. Ejecutar la aplicación: `python app.py`
3. Ejecutar las pruebas de seguridad: `pytest test_security.py -v`
