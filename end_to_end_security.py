import os
import subprocess
import smtplib
from email.message import EmailMessage
from datetime import datetime
from google import genai

# --- CONFIGURACIÓN ---
GEMINI_API_KEY = os.environ.get("GEMINI_API_KEY")
ALERT_EMAIL_TO = os.environ.get("SMTP_USER")
SMTP_SERVER = "smtp.gmail.com"
SMTP_PORT = 587
SMTP_USER = os.environ.get("SMTP_USER")
SMTP_PASS = os.environ.get("SMTP_PASS")

# Puertos comunes sin cifrado que suelen representar riesgo si están expuestos
INSECURE_PORTS = {"21", "23", "80", "110", "143", "3306", "5432", "6379", "27017"}

def run_command(cmd: list[str]) -> str:
    """Ejecuta un comando del sistema de forma segura y devuelve la salida."""
    try:
        result = subprocess.run(cmd, capture_output=True, text=True, check=False, timeout=300)
        return result.stdout.strip() or result.stderr.strip()
    except Exception as e:
        return f"Error ejecutando {' '.join(cmd)}: {e}"

def update_system() -> str:
    """Actualiza la lista de paquetes e instala parches de seguridad (Debian/Ubuntu)."""
    update_out = run_command(["apt-get", "update"])
    # Solo actualizaciones de seguridad o estándar sin interacción
    upgrade_out = run_command(["apt-get", "-y", "-o", "Dpkg::Options::=--force-confold", "upgrade"])
    lines = upgrade_out.splitlines()
    return "\n".join(lines[-10:]) if lines else "Sin cambios en paquetes."

def audit_network() -> str:
    """Inspecta conexiones activas y puertos en escucha buscando tráfico no cifrado."""
    ss_output = run_command(["ss", "-tulnp"])
    established = run_command(["ss", "-tunp", "state", "established"])
    
    flagged = []
    for line in ss_output.splitlines():
        for port in INSECURE_PORTS:
            if f":{port} " in line or f":{port}\t" in line:
                flagged.append(f"[PUERTO INSEGURO/EXPUESTO] {line}")
                
    summary = "=== PUERTOS EN ESCUCHA ===\n" + ss_output
    summary += "\n\n=== ALERTAS DE PUERTOS SIN CIFRAR ===\n" + ("\n".join(flagged) if flagged else "Ninguno detectado.")
    summary += "\n\n=== CONEXIONES ESTABLECIDAS ===\n" + established
    return summary

def read_security_logs() -> str:
    """Extrae intentos fallidos de SSH y errores recientes de autenticación."""
    log_path = "/var/log/auth.log" if os.path.exists("/var/log/auth.log") else "/var/log/syslog"
    if not os.path.exists(log_path):
        return "No se encontró archivo de logs estándar."
    
    # Filtrar últimas 200 líneas relevantes
    cmd = ["grep", "-iE", "failed|invalid|error|unauthorized|accepted publickey", log_path]
    output = run_command(cmd)
    lines = output.splitlines()
    return "\n".join(lines[-80:]) if lines else "Sin eventos sospechosos recientes."

def analyze_with_gemini(raw_report: str) -> str:
    """Envía los datos recolectados a la API de Gemini para evaluar el vector de ataque."""
    if not GEMINI_API_KEY:
        return "ERROR: Variable de entorno GEMINI_API_KEY no configurada.\n\n" + raw_report

    client = genai.Client(api_key=GEMINI_API_KEY)
    prompt = f"""
    Actúa como un analista senior de ciberseguridad (Blue Team). Analiza el siguiente reporte diario de un servidor Linux.
    
    Evalúa:
    1. **Nivel de riesgo global** (Bajo, Medio, Alto, Crítico) y amplitud del vector de ataque.
    2. **Conexiones y puertos:** Identifica puertos sin cifrado expuestos o IPs externas sospechosas.
    3. **Logs de autenticación:** Detecta fuerza bruta, escaneos o accesos anómalos.
    4. **Acciones concretas:** Comandos exactos (ufw, fail2ban, sshd_config) para cerrar las brechas detectadas.

    Datos del sistema:
    {raw_report}
    """
    response = client.models.generate_content(
        model="gemini-3.8-flash",
        contents=prompt,
    )
    return response.text

def send_email_report(subject: str, body: str):
    """Envía el diagnóstico por correo electrónico."""
    if not (SMTP_USER and SMTP_PASS):
        print("Credenciales SMTP no configuradas. Imprimiendo reporte en consola:\n")
        print(body)
        return

    msg = EmailMessage()
    msg["Subject"] = subject
    msg["From"] = SMTP_USER
    msg["To"] = ALERT_EMAIL_TO
    msg.set_content(body)

    with smtplib.SMTP(SMTP_SERVER, SMTP_PORT) as server:
        server.starttls()
        server.login(SMTP_USER, SMTP_PASS)
        server.send_message(msg)

def main():
    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    
    updates = update_system()
    network = audit_network()
    logs = read_security_logs()

    raw_data = (
        f"FECHA: {timestamp}\n\n"
        f"--- ACTUALIZACIONES DEL SISTEMA ---\n{updates}\n\n"
        f"--- AUDITORÍA DE RED ---\n{network}\n\n"
        f"--- LOGS DE SEGURIDAD ---\n{logs}"
    )

    ai_analysis = analyze_with_gemini(raw_data)
    final_report = f"REPORTE DIARIO DE SEGURIDAD ({timestamp})\n{'='*50}\n\n{ai_analysis}"
    
    send_email_report(f"[Seguridad Servidor] Evaluación de Vector de Ataque - {timestamp[:10]}", final_report)

if __name__ == "__main__":
    main()