# Seguridad de la Información — Unidad 5: Seguridad en la Web
## Sistema de Demos Interactivas con Flask

---

### Descripción

Sistema web educativo que implementa los **5 ejemplos prácticos** del material de estudio
de la Unidad 5, permitiendo interactuar con cada concepto en tiempo real.

| # | Ejemplo | Tema |
|---|---------|------|
| 1 | Same-Origin Policy / CORS | `GET /sop` |
| 2 | Gestión segura con JWT | `GET /sesiones` |
| 3 | Prevención de SQL Injection | `GET /sqli` |
| 4 | Content Security Policy (CSP) | `GET /csp` |
| 5 | WAF / ModSecurity (OWASP CRS) | `GET /waf` |

---

### Requisitos

- Python 3.8 o superior
- pip

---

### Instalación y ejecución

```bash
# 1. (Opcional) Crear entorno virtual
python -m venv venv
source venv/bin/activate        # Linux/Mac
venv\Scripts\activate           # Windows

# 2. Instalar dependencias
pip install -r requirements.txt

# 3. Ejecutar el servidor
python app.py
```

Abre tu navegador en: **http://localhost:5000**

---

### Estructura del proyecto

```
seguridad_web/
├── app.py                  # Backend Flask con todos los endpoints
├── requirements.txt
├── README.md
├── templates/
│   ├── base.html           # Layout base con navbar
│   ├── index.html          # Página de inicio con las 5 demos
│   ├── sop.html            # Demo 1: SOP / CORS
│   ├── sesiones.html       # Demo 2: JWT
│   ├── sqli.html           # Demo 3: SQL Injection
│   ├── csp.html            # Demo 4: CSP
│   └── waf.html            # Demo 5: WAF
└── static/
    └── css/
        └── style.css       # Estilos de la interfaz
```

---

### Endpoints de la API

#### Ejemplo 1 — SOP/CORS
| Método | Ruta | Descripción |
|--------|------|-------------|
| GET | `/api/banco/saldo` | Recurso del banco con validación de origen CORS |

#### Ejemplo 2 — JWT
| Método | Ruta | Descripción |
|--------|------|-------------|
| POST | `/api/login` | Login → devuelve access_token + refresh_token |
| GET | `/api/perfil` | Recurso protegido (requiere Bearer token) |
| POST | `/api/refresh` | Renueva el access token con el refresh token |
| POST | `/api/logout` | Invalida el refresh token en el servidor |

#### Ejemplo 3 — SQL Injection
| Método | Ruta | Descripción |
|--------|------|-------------|
| POST | `/api/login-vulnerable` | Login con concatenación SQL (demo educativa) |
| POST | `/api/login-seguro` | Login con prepared statements |

#### Ejemplo 4 — CSP
| Método | Ruta | Descripción |
|--------|------|-------------|
| GET | `/api/csp-sin-politica` | Comentario sin cabeceras de seguridad |
| GET | `/api/csp-con-politica` | Comentario con CSP + X-Frame-Options |

#### Ejemplo 5 — WAF
| Método | Ruta | Descripción |
|--------|------|-------------|
| POST | `/api/waf/request` | Analiza solicitud contra reglas OWASP CRS simuladas |

---

### Usuarios de prueba (Ejemplos 2 y 3)

| Usuario | Contraseña |
|---------|------------|
| admin   | secret123  |
| alice   | pass456    |

---

### Notas importantes

- Esta aplicación es **exclusivamente educativa**. El endpoint `/api/login-vulnerable`
  simula el comportamiento pero no ejecuta código SQL arbitrario real.
- La base de datos es SQLite **en memoria** y se reinicia con cada arranque.
- El servidor WAF usa expresiones regulares que simplifican las reglas reales del OWASP CRS.
- En producción se usaría HTTPS, RS256 para JWT, y una base de datos persistente.
