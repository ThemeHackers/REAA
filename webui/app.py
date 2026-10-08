
import base64
import json
import requests
import os
import datetime
import subprocess
import signal
import sys
import re
import time
import logging
from pathlib import Path
from rich.console import Console
from functools import wraps

console = Console()
log = logging.getLogger(__name__)


rate_limit_store = {}

def rate_limit(max_requests=100, window_seconds=60):
    def decorator(f):
        @wraps(f)
        def decorated_function(*args, **kwargs):
            client_ip = request.remote_addr
            current_time = time.time()
            
            if client_ip in rate_limit_store:
                rate_limit_store[client_ip] = [t for t in rate_limit_store[client_ip] if current_time - t < window_seconds]
            else:
                rate_limit_store[client_ip] = []
            
            if len(rate_limit_store[client_ip]) >= max_requests:
                log.warning(f"Rate limit exceeded for IP: {client_ip}")
                return jsonify({"error": "Rate limit exceeded"}), 429
            
            rate_limit_store[client_ip].append(current_time)
            
            return f(*args, **kwargs)
        return decorated_function
    return decorator


sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from dotenv import load_dotenv
from werkzeug.utils import secure_filename
from flask import Flask, render_template, request, jsonify, Response, send_from_directory
from flask_socketio import SocketIO, emit
from ghidra_assistant import GhidraAssistant
from security_agent import SecurityAgent
from radare2_bridge import Radare2Bridge, Radare2AgentController
from webui.model import model_manager
from models import db, User
from auth import auth_manager, token_required, admin_required

from webui.active_re_agent import get_active_re_agent
from webui.orchestrator_agent import get_orchestrator_agent
from webui.report_agent import get_report_agent


refiner_available = True

load_dotenv()

VALID_API_KEYS = set(os.getenv('VALID_API_KEYS', '').split(',')) if os.getenv('VALID_API_KEYS') else set()
BASE_DIR = Path(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
DATA_DIR = BASE_DIR / 'data'
SAFE_JOB_ID_PATTERN = re.compile(r'^[A-Za-z0-9_-]+$')


def generate_api_key():
    import secrets
    import string
    alphabet = string.ascii_letters + string.digits
    return ''.join(secrets.choice(alphabet) for _ in range(32))

def validate_api_key(api_key):
    if not api_key:
        return False
    return api_key in VALID_API_KEYS


def resolve_job_to_binary_path(job_id):
    """Resolve a job_id to its binary path from local job storage.

    This function is used by Active RE to automatically find the binary
    associated with a local analysis job, eliminating the need to
    manually specify binary_path separately.

    Args:
        job_id: The job ID to look up

    Returns:
        dict: Contains 'binary_path', 'filename', 'job_dir' if found,
              or 'error' if not found
    """
    try:
        jobs_dir = os.path.join(os.path.dirname(os.path.dirname(__file__)), 'data')
        job_path = os.path.join(jobs_dir, job_id)

        if not os.path.exists(job_path):
            return {"error": f"Job directory not found: {job_id}", "found": False}


        binary_extensions = ('.exe', '.dll', '.sys', '.bin', '.elf', '.so', '.o', '.macho')
        binary_file = None
        filename = None

        for file in os.listdir(job_path):
            if file.endswith(binary_extensions):
                binary_file = os.path.join(job_path, file)
                filename = file
                break

        if not binary_file:
            for file in os.listdir(job_path):
                if os.path.isfile(os.path.join(job_path, file)):
                    binary_file = os.path.join(job_path, file)
                    filename = file
                    break

        if not binary_file:
            return {"error": f"No file found in job {job_id}", "found": False}

        return {
            "binary_path": binary_file,
            "filename": filename,
            "job_dir": job_path,
            "job_id": job_id,
            "found": True
        }

    except Exception as e:
        return {"error": f"Failed to resolve job: {str(e)}", "found": False}


def get_local_job_info(job_id):
    """Get comprehensive information about a local analysis job.

    Args:
        job_id: The job ID to look up

    Returns:
        dict: Job information including binary_path, status, metadata
    """
    try:
        jobs_dir = os.path.join(os.path.dirname(os.path.dirname(__file__)), 'data')
        job_path = os.path.join(jobs_dir, job_id)

        if not os.path.exists(job_path):
            return {"error": f"Job not found: {job_id}", "found": False}

     
        job_info = resolve_job_to_binary_path(job_id)

        if not job_info.get("found"):
            return job_info

      
        try:
            file_size = os.path.getsize(job_info["binary_path"])
        except:
            file_size = 0

     
        artifacts_dir = os.path.join(job_path, 'artifacts')
        has_artifacts = os.path.exists(artifacts_dir)

     
        memory_layout_file = os.path.join(artifacts_dir, 'memory_layout.json')
        has_memory_layout = os.path.exists(memory_layout_file)

        return {
            "job_id": job_id,
            "binary_path": job_info["binary_path"],
            "filename": job_info["filename"],
            "job_dir": job_path,
            "file_size": file_size,
            "has_artifacts": has_artifacts,
            "has_memory_layout": has_memory_layout,
            "status": "ready_for_active_re" if has_memory_layout else "needs_analysis",
            "found": True
        }

    except Exception as e:
        return {"error": f"Failed to get job info: {str(e)}", "found": False}


app = Flask(__name__)
jwt_secret = os.getenv('JWT_SECRET_KEY') or os.getenv('SECRET_KEY')
if not jwt_secret:
    jwt_secret = base64.urlsafe_b64encode(os.urandom(32)).decode('utf-8')
app.config['SECRET_KEY'] = jwt_secret
app.config['SQLALCHEMY_DATABASE_URI'] = os.getenv('DATABASE_URL', 'sqlite:///ai_re.db')
app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False
app.config['MAX_CONTENT_LENGTH'] = 100 * 1024 * 1024
app.config['SESSION_COOKIE_SECURE'] = os.getenv('SESSION_COOKIE_SECURE', 'False') == 'True'
app.config['SESSION_COOKIE_HTTPONLY'] = True
app.config['SESSION_COOKIE_SAMESITE'] = 'Lax'


@app.after_request
def add_security_headers(response):
    response.headers['X-Frame-Options'] = 'DENY'
    response.headers['X-Content-Type-Options'] = 'nosniff'
    response.headers['X-XSS-Protection'] = '1; mode=block'
    response.headers['Strict-Transport-Security'] = 'max-age=31536000; includeSubDomains'
    response.headers['Referrer-Policy'] = 'strict-origin-when-cross-origin'
    response.headers['Permissions-Policy'] = 'camera=(), microphone=(), geolocation=()'
    response.headers['Content-Security-Policy'] = (
        "default-src 'self'; "
        "script-src 'self' 'unsafe-inline' 'unsafe-eval' https://cdn.tailwindcss.com https://cdnjs.cloudflare.com; "
        "style-src 'self' 'unsafe-inline' https://cdnjs.cloudflare.com https://fonts.googleapis.com; "
        "img-src 'self' data: https: blob:; "
        "font-src 'self' data: https://fonts.gstatic.com; "
        "connect-src 'self' ws: wss:;"
    )
    return response


cors_origins = os.getenv('CORS_ALLOWED_ORIGINS', 'http://localhost:5000,http://127.0.0.1:5000')
cors_origins_list = [origin.strip() for origin in cors_origins.split(',')]
socketio = SocketIO(app, cors_allowed_origins=cors_origins_list, async_mode='threading', manage_session=False)
auth_manager.set_secret_key(jwt_secret)

db.init_app(app)

assistant = GhidraAssistant()
security_agent = SecurityAgent()
GHIDRA_API_BASE = "http://127.0.0.1:8000"
GHIDRA_API_KEY = os.getenv('GHIDRA_API_KEY', '')
r2_bridge = Radare2Bridge()
r2_agent = Radare2AgentController(r2_bridge)


try:
    import sys
    import os
    from pathlib import Path
    sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    from core.config import settings
    model_path = getattr(settings, 'LLM4DECOMPILE_MODEL_PATH', None)
    backend = getattr(settings, 'LLM4DECOMPILE_BACKEND', 'lmstudio').lower()
    if backend == "lmstudio":
        from core.llm_refiner import initialize_refiner
        initialize_refiner()
        console.print(f"[green][STARTUP] [OK] LLM refiner initialized via LM Studio backend ({model_path})[/green]")
    elif model_path and Path(model_path).exists():
        from core.llm_refiner import get_refiner, initialize_refiner
        console.print("[STARTUP] Pre-loading LLM refiner model from local path...")
        refiner_loaded = initialize_refiner()
        if refiner_loaded:
            console.print("[green][STARTUP] [OK] LLM refiner model loaded successfully[/green]")
        else:
            console.print("[yellow][STARTUP] [WARNING] LLM refiner model failed to load (will load on first use)[/yellow]")
    else:
        console.print("[cyan][STARTUP] [INFO] LLM refiner model deferred (will load on demand or via LM Studio)[/cyan]")
except Exception as e:
    console.print(f"[red][STARTUP] [ERROR] Failed to pre-load LLM refiner: {e}[/red]")


session_file = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), '.session.json')
if os.path.exists(session_file):
    try:
        import json
        with open(session_file, 'r') as f:
            session_data = json.load(f)
    
        with app.app_context():
            db.create_all()
            auth_manager.create_session(session_data['user_id'], session_data['token'])
        console.print("[green][STARTUP] [OK] Session restored from .session.json[/green]")
    except Exception as e:
        console.print(f"[yellow][STARTUP] [WARNING] Failed to load session: {e}[/yellow]")

@app.route('/')
def index():
    return render_template('index.html')

@app.route('/login')
def login_page():
    return render_template('login.html')

@app.route('/favicon.ico')
def favicon():
    return send_from_directory(os.path.join(app.root_path, 'static'),
                               'favicon.ico', mimetype='image/vnd.microsoft.icon')

@app.route('/favicon.svg')
def favicon_svg():
    return send_from_directory(os.path.join(app.root_path, 'static'),
                               'favicon.svg', mimetype='image/svg+xml')

def _validate_job_id(job_id):
    if not job_id or not isinstance(job_id, str) or not SAFE_JOB_ID_PATTERN.fullmatch(job_id):
        raise ValueError("Invalid job_id format")

def _resolve_within_base(base_dir, untrusted_path):
    base_resolved = Path(base_dir).resolve()
    candidate = (base_resolved / untrusted_path).resolve()
    if candidate != base_resolved and base_resolved not in candidate.parents:
        raise ValueError("Path traversal detected")
    return candidate

@app.route('/pseudocode')
def pseudocode():
    return render_template('pseudocode.html')

@app.route('/active-re')
def active_re():
    return render_template('active-re.html')

@app.route('/active-re/plan')
def active_re_plan_page():
    return render_template('active-re-plan.html')

@app.route('/active-re/execute')
def active_re_execute_page():
    return render_template('active-re-execute.html')

@app.route('/active-re/monitor')
def active_re_monitor_page():
    return render_template('active-re-monitor.html')

@app.route('/active-re/orchestrator')
def active_re_orchestrator_page():
    return render_template('active-re-orchestrator.html')

@app.route('/api/jobs/<job_id>/pseudocode/<filename>', methods=['GET'])
@token_required
def get_pseudocode_content(job_id, filename):
    try:
        _validate_job_id(job_id)
        if '/' in filename or '\\' in filename:
            raise ValueError("Invalid filename")

        pseudocode_dir = DATA_DIR / job_id / "artifacts" / "pseudocode"
        file_path = _resolve_within_base(pseudocode_dir, filename)
        
        if not file_path.exists():
            return jsonify({"error": "Pseudocode file not found"}), 404
        
        with open(file_path, 'r', encoding='utf-8') as f:
            content = f.read()
        
        return jsonify({
            "filename": filename,
            "content": content
        })
    except Exception as e:
        log.error(f"Error in get_pseudocode_content: {e}", exc_info=True)
        return jsonify({"error": "Failed to retrieve pseudocode"}), 500

@app.route('/api/auth/register', methods=['POST'])
@rate_limit(max_requests=5, window_seconds=60)
def register():
    try:
        data = request.get_json(silent=True) or {}
        username = str(data.get('username', '')).strip()
        email = str(data.get('email', '')).strip() if data.get('email') else None
        password = str(data.get('password', ''))

        if not username or not password:
            return jsonify({'error': 'Username and password are required'}), 400

     
        if not re.match(r'^[A-Za-z0-9_-]{3,50}$', username):
            return jsonify({'error': 'Username must be 3-50 characters and contain only letters, numbers, underscores, and hyphens'}), 400

        if len(password) < 8 or len(password) > 128:
            return jsonify({'error': 'Password must be between 8 and 128 characters'}), 400

        if email and not re.match(r'^[^@\s]+@[^@\s]+\.[^@\s]+$', email):
            return jsonify({'error': 'Invalid email address format'}), 400

        if User.query.filter_by(username=username).first():
            return jsonify({'error': 'Username already exists'}), 400

        if email and User.query.filter_by(email=email).first():
            return jsonify({'error': 'Email already registered'}), 400

        user = User(username=username, email=email)
        user.set_password(password)
        
        db.session.add(user)
        db.session.commit()
        
        token = auth_manager.generate_token(user.id)
        auth_manager.create_session(user.id, token)
        
        resp = jsonify({
            'success': True,
            'message': 'User registered successfully',
            'token': token,
            'user': user.to_dict()
        })
        resp.set_cookie(
            'token',
            token,
            httponly=True,
            samesite='Lax',
            secure=app.config.get('SESSION_COOKIE_SECURE', False),
            max_age=86400
        )
        return resp, 201
        
    except Exception as e:
        db.session.rollback()
        log.error(f"Error in register: {e}", exc_info=True)
        return jsonify({'error': 'Registration failed'}), 500

@app.route('/api/auth/login', methods=['POST'])
@rate_limit(max_requests=10, window_seconds=60)
def login():
    try:
        data = request.get_json(silent=True) or {}
        username = str(data.get('username', '')).strip()
        password = str(data.get('password', ''))
        
        if not username or not password:
            return jsonify({'error': 'Username and password are required'}), 400
        
        user = User.query.filter_by(username=username).first()
        
   
        if not user or not user.check_password(password):
            return jsonify({'error': 'Invalid username or password'}), 401
        
        if not user.is_active:
            return jsonify({'error': 'Account is inactive. Please contact administrator.'}), 403
        
        user.last_login = datetime.datetime.now(datetime.timezone.utc)
        
        token = auth_manager.generate_token(user.id)
        auth_manager.create_session(user.id, token)
        
        db.session.commit()
        
        session_file = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), '.session.json')
        try:
            with open(session_file, 'w') as f:
                import json
                json.dump({
                    'token': token,
                    'user_id': user.id,
                    'username': user.username,
                    'created_at': datetime.datetime.now(datetime.timezone.utc).isoformat()
                }, f)
        except Exception as e:
            log.warning(f"Could not persist session file: {e}")
        
        resp = jsonify({
            'success': True,
            'token': token,
            'user': user.to_dict()
        })
        resp.set_cookie(
            'token',
            token,
            httponly=True,
            samesite='Lax',
            secure=app.config.get('SESSION_COOKIE_SECURE', False),
            max_age=86400
        )
        return resp

    except Exception as e:
        log.error(f"Error in login: {e}", exc_info=True)
        return jsonify({'error': 'Login failed'}), 500

@app.route('/api/auth/logout', methods=['POST'])
@token_required
def logout():
    try:
        token = None
        auth_header = request.headers.get('Authorization', '')
        if auth_header and ' ' in auth_header:
            token = auth_header.split(' ')[1].strip()
        if not token:
            token = request.cookies.get('token')
            
        if token:
            auth_manager.invalidate_session(token)
        
        session_file = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), '.session.json')
        if os.path.exists(session_file):
            try:
                os.remove(session_file)
            except Exception as e:
                log.error(f"Failed to delete session file: {e}")
        
        resp = jsonify({'success': True, 'message': 'Logged out successfully'})
        resp.delete_cookie('token')
        return resp
        
    except Exception as e:
        log.error(f"Error in logout: {e}", exc_info=True)
        return jsonify({'error': 'Logout failed'}), 500

@app.route('/api/auth/me', methods=['GET'])
def get_current_user():
    try:
        auth_header = request.headers.get('Authorization', '')
        if not auth_header or ' ' not in auth_header:
            return jsonify({'error': 'No token provided'}), 401
        
        token = auth_header.split(' ')[1]
        user_id = auth_manager.verify_token(token)
        
        if not user_id:
            return jsonify({'error': 'Invalid or expired token'}), 401
        
        user = User.query.get(user_id)
        if not user:
            return jsonify({'error': 'User not found'}), 404
        
        return jsonify(user.to_dict())

    except Exception as e:
        log.error(f"Error in get_current_user: {e}", exc_info=True)
        return jsonify({'error': 'Failed to retrieve user info'}), 500

@app.route('/upload', methods=['POST'])
@token_required
@rate_limit(max_requests=20, window_seconds=60)
def upload_file():
    if 'file' not in request.files:
        return jsonify({"error": "No file part in request"}), 400
    file = request.files['file']
    if not file or not file.filename:
        return jsonify({"error": "No selected file"}), 400

    safe_filename = secure_filename(file.filename)
    if not safe_filename:
        return jsonify({"error": "Invalid or dangerous filename"}), 400

    try:
        contents = file.read()

        files = {
            'file': (safe_filename, contents)
        }

        headers = {'X-API-Key': GHIDRA_API_KEY} if GHIDRA_API_KEY else {}
        response = requests.post(f"{GHIDRA_API_BASE}/analyze", files=files, headers=headers)
        response.raise_for_status()

        return jsonify(response.json())

    except requests.exceptions.RequestException as e:
        log.warning(f"Ghidra service offline ({e}). Switching to local standalone job processing.")
        import uuid
        job_id = f"job_{uuid.uuid4().hex[:12]}"
        job_dir = DATA_DIR / job_id
        job_dir.mkdir(parents=True, exist_ok=True)
        (job_dir / "artifacts" / "pseudocode").mkdir(parents=True, exist_ok=True)
        (job_dir / "artifacts" / "refine").mkdir(parents=True, exist_ok=True)

        saved_path = job_dir / safe_filename
        with open(saved_path, "wb") as f_out:
            f_out.write(contents)

        status_info = {
            "job_id": job_id,
            "status": "completed",
            "filename": safe_filename,
            "file_size": len(contents),
            "created_at": datetime.datetime.now().isoformat(),
            "completed_at": datetime.datetime.now().isoformat(),
            "mode": "standalone_local",
            "message": "Loaded in standalone mode (Radare2 / Active RE / LM Studio ready)"
        }
        with open(job_dir / "status.json", "w", encoding="utf-8") as f_s:
            json.dump(status_info, f_s, indent=2)

        return jsonify({
            "job_id": job_id,
            "status": "completed",
            "filename": safe_filename,
            "message": "File uploaded and initialized in standalone mode."
        }), 200
    except Exception as e:
        log.error(f"Error in upload_file: {e}", exc_info=True)
        return jsonify({"error": f"Failed to upload file: {e}"}), 400

@app.route('/chat', methods=['POST'])
@token_required
def chat():
    data = request.get_json()
    user_message = data.get('message')
    job_id = data.get('job_id')

    if not user_message or not job_id:
        return jsonify({"error": "Message and job_id are required"}), 400

    try:
        _validate_job_id(job_id)
    except ValueError:
        return jsonify({"error": "Invalid job_id format"}), 400

    def generate():
        try:
            for chunk in assistant.chat_completion_stream(user_message, job_id):
                yield f"data: {chunk}\n\n"
        except Exception as e:
            log.error(f"Error in chat stream: {e}", exc_info=True)
            error_event = json.dumps({"type": "error", "content": "Chat stream error"})
            yield f"data: {error_event}\n\n"

    return Response(generate(), mimetype='text/event-stream')

@app.route('/jobs', methods=['GET'])
@token_required
def list_jobs():
    try:
        headers = {'X-API-Key': GHIDRA_API_KEY} if GHIDRA_API_KEY else {}
        response = requests.get(f"{GHIDRA_API_BASE}/jobs", headers=headers, timeout=2)
        response.raise_for_status()
        return jsonify(response.json())
    except requests.exceptions.RequestException as e:
        log.info(f"Ghidra API unavailable for list_jobs ({e}), listing local jobs from disk")
        local_jobs = []
        if os.path.exists(DATA_DIR):
            for item in os.listdir(DATA_DIR):
                item_path = DATA_DIR / item
                if item_path.is_dir():
                    status_file = item_path / "status.json"
                    if status_file.exists():
                        try:
                            with open(status_file, "r", encoding="utf-8") as sf:
                                local_jobs.append(json.load(sf))
                            continue
                        except Exception:
                            pass
                    fn = "binary"
                    for f in item_path.iterdir():
                        if f.is_file() and not f.name.endswith(('.json', '.txt', '.log')):
                            fn = f.name
                            break
                    local_jobs.append({
                        "id": item,
                        "job_id": item,
                        "filename": fn,
                        "status": "completed",
                        "created_at": datetime.datetime.fromtimestamp(os.path.getctime(item_path)).isoformat()
                    })
        return jsonify({"jobs": local_jobs}), 200

@app.route('/status/<job_id>', methods=['GET'])
@token_required
def get_status(job_id):
    try:
        _validate_job_id(job_id)
    except ValueError:
        return jsonify({"error": "Invalid job_id format"}), 400
    try:
        headers = {'X-API-Key': GHIDRA_API_KEY} if GHIDRA_API_KEY else {}
        response = requests.get(f"{GHIDRA_API_BASE}/status/{job_id}", headers=headers, timeout=2)
        response.raise_for_status()
        return jsonify(response.json())
    except requests.exceptions.RequestException as e:
        log.info(f"Ghidra API unavailable for get_status ({e}), checking local disk")
        job_dir = DATA_DIR / job_id
        if job_dir.exists():
            status_file = job_dir / "status.json"
            if status_file.exists():
                try:
                    with open(status_file, "r", encoding="utf-8") as sf:
                        return jsonify(json.load(sf)), 200
                except Exception:
                    pass
            return jsonify({
                "job_id": job_id,
                "status": "completed",
                "mode": "standalone_local"
            }), 200
        return jsonify({"error": f"Job {job_id} not found"}), 404

@app.route('/chat/history/<job_id>', methods=['GET'])
@token_required
def get_chat_history(job_id):
    try:
        _validate_job_id(job_id)
    except ValueError:
        return jsonify({"error": "Invalid job_id format"}), 400
    try:
        history = assistant.load_history(job_id)
        return jsonify(history)
    except Exception as e:
        log.error(f"Error in get_chat_history: {e}", exc_info=True)
        return jsonify({"error": "Failed to retrieve chat history"}), 500

@app.route('/chat/history/<job_id>', methods=['DELETE'])
@token_required
def clear_chat_history(job_id):
    try:
        _validate_job_id(job_id)
    except ValueError:
        return jsonify({"error": "Invalid job_id format"}), 400
    try:
        success = assistant.clear_history(job_id)
        if success:
            return jsonify({"success": True, "message": f"Chat history cleared for job {job_id}"})
        else:
            return jsonify({"error": "Failed to clear chat history"}), 500
    except Exception as e:
        log.error(f"Error in clear_chat_history: {e}", exc_info=True)
        return jsonify({"error": "Failed to clear chat history"}), 500

@app.route('/security/analyze', methods=['POST'])
@token_required
def security_analyze():
    data = request.get_json()
    user_message = data.get('message')
    job_id = data.get('job_id')

    if not user_message or not job_id:
        return jsonify({"error": "Message and job_id are required"}), 400

    try:
        _validate_job_id(job_id)
    except ValueError:
        return jsonify({"error": "Invalid job_id format"}), 400

    def generate():
        try:
            for chunk in security_agent.security_analysis_stream(user_message, job_id):
                yield f"data: {chunk}\n\n"
        except Exception as e:
            log.error(f"Error in security_analyze stream: {e}", exc_info=True)
            error_event = json.dumps({"type": "error", "content": "Security analysis error"})
            yield f"data: {error_event}\n\n"

    return Response(generate(), mimetype='text/event-stream')

@app.route('/security/report/<job_id>', methods=['GET'])
@token_required
def security_report(job_id):
    try:
        _validate_job_id(job_id)
    except ValueError:
        return jsonify({"error": "Invalid job_id format"}), 400
    try:
        report = security_agent.generate_security_report(job_id)
        return jsonify(report)
    except Exception as e:
        log.error(f"Error in security_report: {e}", exc_info=True)
        return jsonify({"error": "Failed to generate security report"}), 500

@app.route('/security/history/<job_id>', methods=['DELETE'])
@token_required
def clear_security_history(job_id):
    try:
        _validate_job_id(job_id)
    except ValueError:
        return jsonify({"error": "Invalid job_id format"}), 400
    try:
        success = security_agent.clear_security_history(job_id)
        if success:
            return jsonify({"success": True, "message": f"Security history cleared for job {job_id}"})
        else:
            return jsonify({"error": "Failed to clear security history"}), 500
    except Exception as e:
        log.error(f"Error in clear_security_history: {e}", exc_info=True)
        return jsonify({"error": "Failed to clear security history"}), 500

@app.route('/security/scan', methods=['POST'])
@token_required
def security_scan():
    data = request.get_json()
    job_id = data.get('job_id')
    scan_type = data.get('scan_type', 'comprehensive')
    
    if not job_id:
        return jsonify({"error": "job_id is required"}), 400

    try:
        _validate_job_id(job_id)
    except ValueError:
        return jsonify({"error": "Invalid job_id format"}), 400
    
    try:
        if scan_type == 'memory':
            result = security_agent._detect_memory_corruption(job_id)
        elif scan_type == 'apis':
            result = security_agent._scan_dangerous_apis(job_id)
        elif scan_type == 'input':
            result = security_agent._check_input_validation(job_id)
        elif scan_type == 'privilege':
            result = security_agent._assess_privilege_escalation(job_id)
        else:
            result = security_agent._analyze_binary_security(job_id)

        return jsonify(result)
    except Exception as e:
        log.error(f"Error in security_scan: {e}", exc_info=True)
        return jsonify({"error": "Security scan failed"}), 500

@app.route('/api/jobs', methods=['GET'])
@token_required
def api_list_jobs():
    try:
        import os
        
        data_dir = os.path.join(os.path.dirname(os.path.dirname(__file__)), 'data')
        job_directories = []
        
        if os.path.exists(data_dir):
            for item in os.listdir(data_dir):
                item_path = os.path.join(data_dir, item)
                if os.path.isdir(item_path) and len(item) == 32:
                    job_directories.append(item)
        
        console.print(f"[cyan][OK]Found job directories: {job_directories}[/cyan]")
        
        try:
            headers = {'X-API-Key': GHIDRA_API_KEY} if GHIDRA_API_KEY else {}
            response = requests.get(f"{GHIDRA_API_BASE}/jobs", timeout=5, headers=headers)
            response.raise_for_status()
            
            jobs_data = response.json()
            print(f"Ghidra API response: {jobs_data}")
            
            raw_jobs = []
            if isinstance(jobs_data, list):
                raw_jobs = jobs_data
            elif isinstance(jobs_data, dict):
                if 'jobs' in jobs_data:
                    raw_jobs = jobs_data['jobs']
                elif 'data' in jobs_data:
                    raw_jobs = jobs_data['data']
                else:
                    raw_jobs = [jobs_data]
            else:
                raw_jobs = []
            

            local_jobs = {}
            for job_id in job_directories:
                job_dir = os.path.join(data_dir, job_id)
                if os.path.exists(job_dir):
                    filename = 'Unknown'
                    binary_extensions = ('.exe', '.dll', '.sys', '.bin', '.elf', '.so', '.o', '.macho')
                    for file in os.listdir(job_dir):
                        if file.endswith(binary_extensions):
                            filename = file
                            break
                    if filename == 'Unknown':
                        for file in os.listdir(job_dir):
                            if os.path.isfile(os.path.join(job_dir, file)):
                                filename = file
                                break
                    local_jobs[job_id] = {
                        'filename': filename,
                        'status': 'completed',
                        'created_at': os.path.getctime(job_dir),
                        'completed_at': os.path.getctime(job_dir),
                        'file_size': 0,
                        'duration': 0,
                        'error_message': None
                    }
            
          
            if raw_jobs:

                api_jobs_by_filename = {}
                for job in raw_jobs:
                    filename = job.get('filename', job.get('file_name', ''))
                    if filename:
                        api_jobs_by_filename[filename] = job
                
                enhanced_jobs = []
                for job_id, local_job in local_jobs.items():
                    filename = local_job['filename']
                    api_job = api_jobs_by_filename.get(filename)
                    
                    if api_job:
                     
                        enhanced_job = {
                            'id': job_id,  
                            'filename': api_job.get('filename', api_job.get('file_name', local_job['filename'])),
                            'file_name': api_job.get('filename', api_job.get('file_name', local_job['filename'])),
                            'status': api_job.get('status', local_job['status']),
                            'created_at': api_job.get('created_at', local_job['created_at']),
                            'completed_at': api_job.get('completed_at', local_job['completed_at']),
                            'file_size': api_job.get('file_size', local_job['file_size']),
                            'duration': api_job.get('duration', local_job['duration']),
                            'error_message': api_job.get('error_message', local_job['error_message'])
                        }
                    else:
                        
                        enhanced_job = {
                            'id': job_id,
                            'filename': local_job['filename'],
                            'file_name': local_job['filename'],
                            'status': local_job['status'],
                            'created_at': local_job['created_at'],
                            'completed_at': local_job['completed_at'],
                            'file_size': local_job['file_size'],
                            'duration': local_job['duration'],
                            'error_message': local_job['error_message']
                        }
                    enhanced_jobs.append(enhanced_job)
            else:
             
                enhanced_jobs = [
                    {
                        'id': job_id,
                        **local_job
                    }
                    for job_id, local_job in local_jobs.items()
                ]
            
            return jsonify({'jobs': enhanced_jobs})
            
        except requests.exceptions.RequestException as e:
            console.print(f"[red]Ghidra API not available: {e}[/red]")
            enhanced_jobs = []
            for job_id in job_directories:
                job_dir = os.path.join(data_dir, job_id)
                filename = 'Unknown'
                if os.path.exists(job_dir):
                    for file in os.listdir(job_dir):
                        if file.endswith('.sys') or file.endswith('.exe') or file.endswith('.dll'):
                            filename = file
                            break
                
                enhanced_job = {
                    'id': job_id,
                    'filename': filename,
                    'file_name': filename,
                    'status': 'completed',
                    'created_at': os.path.getctime(job_dir),
                    'completed_at': os.path.getctime(job_dir),
                    'file_size': 0,
                    'duration': 0,
                    'error_message': None
                }
                enhanced_jobs.append(enhanced_job)
            
            return jsonify({'jobs': enhanced_jobs})

    except Exception as e:
        log.error(f"Error in api_list_jobs: {e}", exc_info=True)
        return jsonify({"error": "Failed to retrieve jobs"}), 500

@app.route('/api/jobs/<job_id>', methods=['DELETE'])
@token_required
def delete_job(job_id):
    try:
        ghidra_available = False
        try:
            headers = {'X-API-Key': GHIDRA_API_KEY} if GHIDRA_API_KEY else {}
            status_response = requests.get(f"{GHIDRA_API_BASE}/status/{job_id}", timeout=2, headers=headers)
            if status_response.status_code == 200:
                ghidra_available = True
                delete_response = requests.delete(f"{GHIDRA_API_BASE}/jobs/{job_id}", timeout=2, headers=headers)
                delete_response.raise_for_status()
        except (requests.exceptions.RequestException, requests.exceptions.Timeout):
            ghidra_available = False
        
        cleanup_result = cleanup_job_data(job_id)
        
        return jsonify({
            "success": True,
            "message": f"Job {job_id} deleted successfully" + (" (local cleanup only - Ghidra API offline)" if not ghidra_available else ""),
            "cleanup_result": cleanup_result,
            "ghidra_available": ghidra_available
        })

    except Exception as e:
        log.error(f"Error in delete_job: {e}", exc_info=True)
        return jsonify({"error": "Failed to delete job"}), 500

@app.route('/api/jobs/<job_id>', methods=['GET'])
@token_required
def api_get_job(job_id):
    try:
        headers = {'X-API-Key': GHIDRA_API_KEY} if GHIDRA_API_KEY else {}
        status_response = requests.get(f"{GHIDRA_API_BASE}/status/{job_id}", headers=headers)
        status_response.raise_for_status()
        status_data = status_response.json()
        
        try:
            history = assistant.load_history(job_id)
        except:
            history = []
        
        try:
            security_report = security_agent.generate_security_report(job_id)
        except:
            security_report = None
        
        job_dir = os.path.join(os.path.dirname(os.path.dirname(__file__)), 'data', job_id)
        binary_path = None
        if os.path.exists(job_dir):
            for file in os.listdir(job_dir):
                if file.endswith('.exe') or file.endswith('.sys') or file.endswith('.dll') or file.endswith('.bin'):
                    binary_path = os.path.join(job_dir, file)
                    break
        
        job_details = {
            'id': job_id,
            'status': status_data.get('status'),
            'filename': status_data.get('filename'),
            'created_at': status_data.get('created_at'),
            'completed_at': status_data.get('completed_at'),
            'file_size': status_data.get('file_size'),
            'duration': status_data.get('duration'),
            'error_message': status_data.get('error_message'),
            'chat_history': history,
            'security_report': security_report,
            'binary_path': binary_path
        }
        
        return jsonify(job_details)

    except requests.exceptions.RequestException as e:
        log.error(f"Failed to get job details: {e}", exc_info=True)
        return jsonify({"error": "Failed to get job details"}), 500
    except Exception as e:
        log.error(f"Error in api_get_job: {e}", exc_info=True)
        return jsonify({"error": "Failed to retrieve job details"}), 500

@app.route('/api/jobs/<job_id>/download', methods=['GET'])
@token_required
def api_download_job_results(job_id):
    try:
        import zipfile
        import io
        import os

        log.info(f"[Download] Starting download for job: {job_id}")

      
        jobs_dir = os.path.join(os.path.dirname(os.path.dirname(__file__)), 'data')
        job_path = os.path.join(jobs_dir, job_id)

        if not os.path.exists(job_path):
            log.error(f"[Download] Job directory not found: {job_path}")
            return jsonify({"error": "Job not found", "details": f"Job ID {job_id} does not exist"}), 404

        zip_buffer = io.BytesIO()

        with zipfile.ZipFile(zip_buffer, 'w', zipfile.ZIP_DEFLATED) as zip_file:
         
            try:
                history = assistant.load_history(job_id)
                zip_file.writestr(f"chat_history_{job_id}.json", json.dumps(history, indent=2))
            except Exception as e:
                log.warning(f"[Download] Failed to load chat history: {e}")
                zip_file.writestr(f"chat_history_error.txt", f"Failed to retrieve chat history: {e}")

          
            try:
                security_report = security_agent.generate_security_report(job_id)
                zip_file.writestr(f"security_report_{job_id}.json", json.dumps(security_report, indent=2))
            except Exception as e:
                log.warning(f"[Download] Failed to generate security report: {e}")
                zip_file.writestr(f"security_report_error.txt", f"Failed to generate security report: {e}")

  
            try:
                headers = {'X-API-Key': GHIDRA_API_KEY} if GHIDRA_API_KEY else {}
                status_response = requests.get(f"{GHIDRA_API_BASE}/status/{job_id}", headers=headers, timeout=5)
                if status_response.ok:
                    status_data = status_response.json()
                    zip_file.writestr(f"job_status_{job_id}.json", json.dumps(status_data, indent=2))
            except Exception as e:
                log.warning(f"[Download] Failed to retrieve job status: {e}")
                zip_file.writestr(f"job_status_error.txt", f"Failed to retrieve job status: {e}")

           
            memory_file = os.path.join(job_path, 'artifacts', 'memory_layout.json')
            if os.path.exists(memory_file):
                try:
                    with open(memory_file, 'r') as f:
                        memory_data = json.load(f)
                    zip_file.writestr(f"memory_layout_{job_id}.json", json.dumps(memory_data, indent=2))
                except Exception as e:
                    log.warning(f"[Download] Failed to add memory layout: {e}")

         
            binary_files = [f for f in os.listdir(job_path) if f.endswith(('.exe', '.dll', '.bin', '.elf', '.so', '.o'))]
            for binary_file in binary_files:
                binary_path = os.path.join(job_path, binary_file)
                try:
                    zip_file.write(binary_path, arcname=f"binary_{binary_file}")
                except Exception as e:
                    log.warning(f"[Download] Failed to add binary file: {e}")

          
            results_file = os.path.join(job_path, 'artifacts', 'analysis_results.json')
            if os.path.exists(results_file):
                try:
                    with open(results_file, 'r') as f:
                        results_data = json.load(f)
                    zip_file.writestr(f"analysis_results_{job_id}.json", json.dumps(results_data, indent=2))
                except Exception as e:
                    log.warning(f"[Download] Failed to add analysis results: {e}")

           
            manifest = {
                "job_id": job_id,
                "export_time": datetime.datetime.now().isoformat(),
                "files_included": [
                    "chat_history",
                    "security_report",
                    "job_status",
                    "memory_layout" if os.path.exists(memory_file) else None,
                    "binary" if binary_files else None,
                    "analysis_results" if os.path.exists(results_file) else None
                ]
            }
            zip_file.writestr("manifest.json", json.dumps(manifest, indent=2))

        zip_buffer.seek(0)

        log.info(f"[Download] Successfully created zip for job: {job_id}")

        return Response(
            zip_buffer.getvalue(),
            mimetype='application/zip',
            headers={
                'Content-Disposition': f'attachment; filename=analysis_results_{job_id[:8]}.zip'
            }
        )

    except Exception as e:
        log.error(f"[Download] Failed to download results: {e}", exc_info=True)
        return jsonify({"error": f"Failed to download results: {e}"}), 500

@app.route('/api/system/status', methods=['GET'])
@token_required
def api_system_status():
    try:
        ghidra_online = False
        try:
            response = requests.get(f"{GHIDRA_API_BASE}/health", timeout=2)
            if response.status_code == 200:
                ghidra_online = True
        except requests.exceptions.RequestException:
            ghidra_online = False

        return jsonify({
            'ghidra_online': ghidra_online,
            'ghidra_api_url': GHIDRA_API_BASE,
            'docker_command': 'docker-compose up -d',
            'standalone_mode': True
        }), 200
    except Exception as e:
        log.warning(f"Error in api_system_status: {e}")
        return jsonify({
            'ghidra_online': False,
            'error': str(e),
            'ghidra_api_url': GHIDRA_API_BASE,
            'standalone_mode': True
        }), 200

@app.route('/api/docker/status', methods=['GET'])
@token_required
def api_docker_status():
    try:
        import shutil
        if not shutil.which('docker'):
            return jsonify({
                'docker_available': False,
                'available': False,
                'status': 'offline',
                'docker_version': 'Not installed (Standalone mode)',
                'containers': [],
                'total_containers': 0,
                'running_containers': 0,
                'message': 'Docker is not installed. REAA running in standalone mode.'
            }), 200

        result = subprocess.run(
            ['docker', 'ps', '--format', '{{.ID}}|{{.Names}}|{{.Status}}|{{.Ports}}'],
            capture_output=True,
            text=True,
            timeout=5
        )

        allowed_containers = {'ghidra-redis', 'ghidra-celery-beat', 'ghidra-celery-worker', 'ghidra-api'}
        containers = []
        if result.returncode == 0:
            for line in result.stdout.strip().split('\n'):
                if line:
                    parts = line.split('|')
                    if len(parts) >= 3:
                        container_id = parts[0]
                        name = parts[1]
                        status = parts[2]
                        ports = parts[3] if len(parts) > 3 else ''
                        if name not in allowed_containers:
                            continue
                        if 'healthy' in status.lower():
                            health = 'healthy'
                        elif 'exited' in status.lower() or 'dead' in status.lower():
                            health = 'stopped'
                        elif 'restarting' in status.lower():
                            health = 'restarting'
                        else:
                            health = 'running'
                        containers.append({
                            'container_id': container_id,
                            'name': name,
                            'status': status,
                            'health': health,
                            'ports': ports
                        })

        system_result = subprocess.run(
            ['docker', 'version', '--format', '{{.Server.Version}}'],
            capture_output=True,
            text=True,
            timeout=3
        )
        docker_version = system_result.stdout.strip() if system_result.returncode == 0 else 'Unknown'

        return jsonify({
            'docker_available': True,
            'available': True,
            'status': 'running' if containers else 'offline',
            'containers': containers,
            'docker_version': docker_version,
            'total_containers': len(containers),
            'running_containers': sum(1 for c in containers if c['health'] in ['running', 'healthy'])
        }), 200
    except (subprocess.TimeoutExpired, FileNotFoundError) as e:
        log.warning(f"Docker command unreachable: {e}")
        return jsonify({
            'docker_available': False,
            'available': False,
            'status': 'offline',
            'docker_version': 'Offline / Not Installed',
            'containers': [],
            'total_containers': 0,
            'running_containers': 0,
            'message': 'Docker is not running or not installed.'
        }), 200
    except Exception as e:
        log.warning(f"Error checking Docker status: {e}")
        return jsonify({
            'docker_available': False,
            'available': False,
            'status': 'offline',
            'docker_version': 'Unknown',
            'containers': [],
            'total_containers': 0,
            'running_containers': 0,
            'error': str(e)
        }), 200

@app.route('/api/docker/logs/<container_name>', methods=['GET'])
@token_required
def api_docker_logs(container_name):
    if not container_name or not re.match(r'^[a-zA-Z0-9][a-zA-Z0-9_.-]*$', container_name):
        return jsonify({'error': 'Invalid container name format'}), 400
    try:
        import shutil
        if not shutil.which('docker'):
            return jsonify({
                'container': container_name,
                'logs': 'Docker is not installed on this system. Operating in standalone mode.'
            }), 200

        lines = request.args.get('lines', 50, type=int)
        log.info(f"Getting logs for container: {container_name}, lines: {lines}")

        result = subprocess.run(
            ['docker', 'logs', '--tail', str(lines), container_name],
            capture_output=True,
            text=True,
            timeout=5
        )

        logs = result.stdout if result.stdout else ""
        if result.stderr:
            logs += "\n" + result.stderr

        return jsonify({
            'container': container_name,
            'logs': logs if logs.strip() else 'No logs available or container not running.'
        }), 200
    except (subprocess.TimeoutExpired, FileNotFoundError) as e:
        log.warning(f"Docker logs command failed: {e}")
        return jsonify({
            'container': container_name,
            'logs': f'Docker command not available: {e}'
        }), 200
    except Exception as e:
        log.error(f"Error in api_docker_logs: {e}", exc_info=True)
        return jsonify({
            'container': container_name,
            'logs': f'Failed to retrieve container logs: {e}'
        }), 200

@app.route('/api/gpu/status', methods=['GET'])
@token_required
def api_gpu_status():
    try:
        import sys
        import os
        sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
        from core.gpu_monitor import get_gpu_monitor
        monitor = get_gpu_monitor()
        gpu_stats = monitor.get_gpu_stats()
        return jsonify(gpu_stats), 200
    except Exception as e:
        log.warning(f"Error in api_gpu_status: {e}")
        return jsonify({
            "available": False,
            "device_name": "CPU Mode",
            "memory_used": 0,
            "memory_total": 0,
            "gpu_utilization": 0,
            "status": "Running on CPU (GPU monitor unavailable)"
        }), 200

@app.route('/gpu/status', methods=['GET'])
def gpu_status():
    try:
        import sys
        import os
        sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
        from core.gpu_monitor import get_gpu_monitor
        monitor = get_gpu_monitor()
        gpu_stats = monitor.get_gpu_stats()
        return jsonify(gpu_stats), 200
    except Exception as e:
        log.warning(f"Error in gpu_status: {e}")
        return jsonify({
            "available": False,
            "device_name": "CPU Mode",
            "memory_used": 0,
            "memory_total": 0,
            "gpu_utilization": 0
        }), 200

@app.route('/gpu/detailed', methods=['GET'])
def gpu_detailed():
    try:
        import sys
        import os
        sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
        from core.gpu_monitor import get_gpu_monitor
        monitor = get_gpu_monitor()
        gpu_info = monitor.get_detailed_info()
        return jsonify(gpu_info), 200
    except Exception as e:
        log.warning(f"Error in gpu_detailed: {e}")
        return jsonify({
            "available": False,
            "device_name": "CPU Mode",
            "details": "GPU monitoring unavailable, operating in standard CPU mode"
        }), 200

@app.route('/results/<job_id>/function/<addr>/refine', methods=['GET'])
def get_refined(job_id, addr):
    try:
        _validate_job_id(job_id)
        addr_norm = addr.lower().strip()
        if not addr_norm.startswith("0x"):
            addr_norm = "0x" + addr_norm
        if not re.fullmatch(r"0x[0-9a-f]+", addr_norm):
            return jsonify({"error": "Invalid function address format"}), 400

        refine_dir = DATA_DIR / job_id / "artifacts" / "refine"
        f = _resolve_within_base(refine_dir, f"{addr_norm}.c")
        if not f.exists():
            return jsonify({"error": "refined code not found"}), 404
        with open(f, 'r') as file:
            content = file.read()
        return content, 200, {'Content-Type': 'text/plain'}
    except Exception as e:
        log.error(f"Error in get_refined: {e}", exc_info=True)
        return jsonify({"error": "Failed to retrieve refined code"}), 500

@app.route('/api/jobs/<job_id>/refine/batch', methods=['POST'])
@token_required
def batch_refine(job_id):
    try:
        import os
        import sys
        import concurrent.futures
        from pathlib import Path

        sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

        from core.llm_refiner import get_refiner

        refiner = get_refiner()
        if not refiner.is_available():
            return jsonify({
                "error": "LLM refiner not available. Please configure LLM4DECOMPILE_MODEL_PATH in .env file and ensure the model is downloaded."
            }), 503

        data_dir = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), 'data')
        pseudocode_dir = os.path.join(data_dir, job_id, "artifacts", "pseudocode")
        refine_dir = os.path.join(data_dir, job_id, "artifacts", "refine")

        os.makedirs(refine_dir, exist_ok=True)

        pseudocode_files = []
        if os.path.exists(pseudocode_dir):
            for f in os.listdir(pseudocode_dir):
                if f.endswith('.c'):
                    addr = f.replace('.c', '')
                    refined_file = os.path.join(refine_dir, f)

                    if not os.path.exists(refined_file):
                        pseudocode_file = os.path.join(pseudocode_dir, f)
                        pseudocode_files.append((addr, pseudocode_file, refined_file))

        if not pseudocode_files:
            return jsonify({
                "message": "No files to refine (all pseudocode files already have refined versions)",
                "total_files": 0,
                "processed": 0
            })

        def refine_single(addr, pseudocode_file, refined_file):
            try:
                with open(pseudocode_file, 'r', encoding='utf-8') as f:
                    pseudocode = f.read()

                refined_code = refiner.refine_pseudo_code(pseudocode)

                if refined_code is None:
                    return {"addr": addr, "status": "error", "error": "Model returned empty result"}

                with open(refined_file, 'w', encoding='utf-8') as f:
                    f.write(refined_code)

                return {"addr": addr, "status": "success"}
            except Exception as e:
                return {"addr": addr, "status": "error", "error": "ASM analysis failed"}
        

        results = []
        with concurrent.futures.ThreadPoolExecutor(max_workers=2) as executor:
            futures = {
                executor.submit(refine_single, addr, pseudocode_file, refined_file): addr
                for addr, pseudocode_file, refined_file in pseudocode_files
            }

            for future in concurrent.futures.as_completed(futures):
                result = future.result()
                results.append(result)

        success_count = sum(1 for r in results if r["status"] == "success")
        error_count = sum(1 for r in results if r["status"] == "error")

        return jsonify({
            "message": f"Batch refinement completed",
            "total_files": len(pseudocode_files),
            "processed": len(results),
            "success": success_count,
            "errors": error_count,
            "results": results
        })
    except Exception as e:
        log.error(f"Error in batch_refine: {e}", exc_info=True)
        return jsonify({"error": "Batch refinement failed"}), 500

@app.route('/api/jobs/<job_id>/pseudocode/files', methods=['GET'])
@token_required
def get_pseudocode_files(job_id):
    try:
        import os
        from pathlib import Path
        
        data_dir = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), 'data')
        pseudocode_dir = os.path.join(data_dir, job_id, "artifacts", "pseudocode")
        refine_dir = os.path.join(data_dir, job_id, "artifacts", "refine")
        
        files = []
        refined_files = []
        
        if os.path.exists(pseudocode_dir):
            for f in os.listdir(pseudocode_dir):
                if f.endswith('.c'):
                    files.append(f)
        
        if os.path.exists(refine_dir):
            for f in os.listdir(refine_dir):
                if f.endswith('.c'):
                    refined_files.append(f)
        
        return jsonify({
            "files": sorted(files),
            "refined_files": sorted(refined_files)
        })
    except Exception as e:
        log.error(f"Error in get_pseudocode_files: {e}", exc_info=True)
        return jsonify({"error": "Failed to retrieve pseudocode files"}), 500

@app.route('/api/jobs/<job_id>/diff/<filename>', methods=['GET'])
@token_required
def get_file_diff(job_id, filename):
    try:
        import difflib
        _validate_job_id(job_id)
        if '/' in filename or '\\' in filename:
            return jsonify({"error": "Invalid filename"}), 400
        
        pseudocode_dir = DATA_DIR / job_id / "artifacts" / "pseudocode"
        refine_dir = DATA_DIR / job_id / "artifacts" / "refine"
        
        pseudocode_file = _resolve_within_base(pseudocode_dir, filename)
        refined_file = _resolve_within_base(refine_dir, filename)
        
        if not pseudocode_file.exists():
            return jsonify({"error": "Pseudocode file not found"}), 404
        
        if not refined_file.exists():
            return jsonify({"error": "Refined file not found"}), 404
        
        with open(pseudocode_file, 'r', encoding='utf-8') as f:
            original = f.readlines()
        
        with open(refined_file, 'r', encoding='utf-8') as f:
            refined = f.readlines()
        
        diff = list(difflib.unified_diff(original, refined, fromfile=f'pseudocode/{filename}', tofile=f'refine/{filename}', lineterm=''))
        
        return jsonify({
            "filename": filename,
            "diff": ''.join(diff),
            "has_changes": len(diff) > 0
        })
    except Exception as e:
        log.error(f"Error in get_file_diff: {e}", exc_info=True)
        return jsonify({"error": "Failed to retrieve file diff"}), 500

@app.route('/api/jobs/<job_id>/refine/selective', methods=['POST'])
@token_required
def selective_refine(job_id):
    try:
        import os
        import sys
        import concurrent.futures
        from pathlib import Path

        sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

        from core.llm_refiner import get_refiner

        refiner = get_refiner()
        if not refiner.is_available():
            return jsonify({
                "error": "LLM refiner not available. Please configure LLM4DECOMPILE_MODEL_PATH in .env file and ensure the model is downloaded."
            }), 503

        data_dir = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), 'data')
        pseudocode_dir = os.path.join(data_dir, job_id, "artifacts", "pseudocode")
        refine_dir = os.path.join(data_dir, job_id, "artifacts", "refine")

        os.makedirs(refine_dir, exist_ok=True)

        request_data = request.get_json() or {}
        selected_files = request_data.get('files', [])

        if not selected_files:
            return jsonify({"error": "No files specified for refinement"}), 400

        pseudocode_files = []
        for filename in selected_files:
            if not filename.endswith('.c'):
                filename = filename + '.c'

            pseudocode_file = os.path.join(pseudocode_dir, filename)
            refined_file = os.path.join(refine_dir, filename)

            if os.path.exists(pseudocode_file):
                addr = filename.replace('.c', '')
                pseudocode_files.append((addr, pseudocode_file, refined_file))

        if not pseudocode_files:
            return jsonify({
                "message": "No valid pseudocode files found for refinement",
                "total_files": 0,
                "processed": 0
            })

        def refine_single(addr, pseudocode_file, refined_file):
            try:
                with open(pseudocode_file, 'r', encoding='utf-8') as f:
                    pseudocode = f.read()

                refined_code = refiner.refine_pseudo_code(pseudocode)
                if refined_code is None:
                    return {"addr": addr, "status": "error", "error": "Model returned empty result"}

                with open(refined_file, 'w', encoding='utf-8') as f:
                    f.write(refined_code)

                return {"addr": addr, "status": "success"}
            except Exception as e:
                log.error(f"Error refining {addr}: {e}", exc_info=True)
                return {"addr": addr, "status": "error", "error": "ASM analysis failed"}

        results = []
        with concurrent.futures.ThreadPoolExecutor(max_workers=2) as executor:
            futures = {
                executor.submit(refine_single, addr, pseudocode_file, refined_file): addr
                for addr, pseudocode_file, refined_file in pseudocode_files
            }

            for future in concurrent.futures.as_completed(futures):
                result = future.result()
                results.append(result)

        success_count = sum(1 for r in results if r["status"] == "success")
        error_count = sum(1 for r in results if r["status"] == "error")

        return jsonify({
            "message": f"Selective refinement completed",
            "total_files": len(pseudocode_files),
            "processed": len(results),
            "success": success_count,
            "errors": error_count,
            "results": results
        })
    except Exception as e:
        log.error(f"Error in selective_refine: {e}", exc_info=True)
        return jsonify({"error": "Selective refinement failed"}), 500

@app.route('/api/jobs/cleanup', methods=['POST'])
@token_required
def api_cleanup_jobs():
    try:
        data = request.get_json() or {}
        older_than_days = data.get('older_than_days', 7)
        keep_running = data.get('keep_running', True)
        
        headers = {'X-API-Key': GHIDRA_API_KEY} if GHIDRA_API_KEY else {}
        jobs_response = requests.get(f"{GHIDRA_API_BASE}/jobs", headers=headers)
        jobs_response.raise_for_status()
        jobs_data = jobs_response.json()
        
        jobs_to_delete = []
        cutoff_time = (datetime.datetime.now() - datetime.timedelta(days=older_than_days)).timestamp()
        
        for job in jobs_data.get('jobs', []):
            job_status = job.get('status')
            job_created = job.get('created_at', 0)
            
            if keep_running and job_status == 'running':
                continue
            
            if job_status in ['completed', 'failed', 'cancelled'] and job_created < cutoff_time:
                jobs_to_delete.append(job.get('id'))
        
        deleted_count = 0
        errors = []
        
        for job_id in jobs_to_delete:
            try:
                delete_response = requests.delete(f"{GHIDRA_API_BASE}/jobs/{job_id}", headers=headers)
                if delete_response.ok:
                    cleanup_job_data(job_id)
                    deleted_count += 1
                else:
                    errors.append(f"Failed to delete job {job_id}")
            except Exception as e:
                log.error(f"Error deleting job {job_id}: {e}", exc_info=True)
                errors.append(f"Error deleting job {job_id}")

        return jsonify({
            "deleted_count": deleted_count,
            "errors": errors
        })

    except Exception as e:
        log.error(f"Error in api_cleanup_jobs: {e}", exc_info=True)
        return jsonify({"error": "Failed to cleanup jobs"}), 500

def cleanup_job_data(job_id):
    import os
    import glob
    import shutil
    
    cleanup_result = {
        'chat_history': False,
        'cache_files': False,
        'temp_files': False,
        'data_folder': False
    }
    
    current_dir = os.path.dirname(os.path.abspath(__file__))
    data_dir = os.path.join(os.path.dirname(current_dir), 'data')
    
    try:
        history_file = os.path.join(current_dir, f"chat_history_{job_id}.json")
        if os.path.exists(history_file):
            os.remove(history_file)
            cleanup_result['chat_history'] = True
            print(f"Deleted chat history: {history_file}")
    except Exception as e:
        print(f"Failed to delete chat history: {e}")
    
    try:
        cache_pattern = os.path.join(current_dir, f"*_{job_id}_*")
        for cache_file in glob.glob(cache_pattern):
            os.remove(cache_file)
            cleanup_result['cache_files'] = True
            print(f"Deleted cache file: {cache_file}")
    except Exception as e:
        print(f"Failed to delete cache files: {e}")
    
    try:
        temp_pattern = os.path.join(current_dir, f"temp_{job_id}_*")
        for temp_file in glob.glob(temp_pattern):
            os.remove(temp_file)
            cleanup_result['temp_files'] = True
            print(f"Deleted temp file: {temp_file}")
    except Exception as e:
        print(f"Failed to delete temp files: {e}")
    
    try:
        data_folder = os.path.join(data_dir, job_id)
        if os.path.exists(data_folder):
            shutil.rmtree(data_folder)
            cleanup_result['data_folder'] = True
            print(f"Deleted data folder: {data_folder}")
        else:
            print(f"Data folder not found: {data_folder}")
    except Exception as e:
        print(f"Failed to delete data folder: {e}")
    
    print(f"Cleanup result for job {job_id}: {cleanup_result}")
    return cleanup_result

@app.route('/api/r2/status', methods=['GET'])
@token_required
def r2_status():
    available = r2_bridge.check_r2_available()
    version = r2_bridge.get_version() if available else None
    return jsonify({
        "available": available,
        "version": version
    })

@app.route('/api/r2/analyze', methods=['POST'])
@token_required
def r2_analyze():
    log.info(f"r2_analyze called - files in request: {list(request.files.keys()) if request.files else 'None'}")
    log.info(f"r2_analyze called - content type: {request.content_type}")

    if 'file' in request.files:
        file = request.files['file']
        if file.filename:
            safe_name = secure_filename(file.filename)
            if not safe_name:
                return jsonify({"error": "Invalid or dangerous filename"}), 400
            log.info(f"Processing uploaded file: {safe_name}")
          
            temp_dir = tempfile.mkdtemp(prefix="r2_upload_")
            file_path = os.path.join(temp_dir, safe_name)
            file.save(file_path)

            try:
                result = r2_bridge.analyze_file(file_path)
                return jsonify(result)
            finally:
                shutil.rmtree(temp_dir, ignore_errors=True)

    data = request.get_json()
    log.info(f"JSON data received: {data}")
    file_path = data.get('file_path') if data else None

    if not file_path:
        log.error("No file_path in JSON data")
        return jsonify({"error": "File upload or file_path required"}), 400

    resolved_path = Path(file_path).resolve()
    if not resolved_path.is_file():
        return jsonify({"error": "File does not exist or is not a regular file"}), 400

    log.info(f"Analyzing file at path: {resolved_path}")
    result = r2_bridge.analyze_file(str(resolved_path))
    return jsonify(result)

@app.route('/api/r2/command', methods=['POST'])
@token_required
def r2_execute_command():
    data = request.get_json()
    if not data:
        return jsonify({"error": "JSON body required"}), 400
    command = data.get('command')
    job_id = data.get('job_id')
    
    if not command:
        return jsonify({"error": "Command required"}), 400

    from radare2_bridge import validate_r2_command
    is_safe, reason = validate_r2_command(command)
    if not is_safe:
        return jsonify({"success": False, "error": f"Command rejected: {reason}"}), 400
    
    if data.get('autonomous', False):
        if not r2_agent.validate_command(command):
            return jsonify({"error": "Command not allowed by current boundaries"}), 403
    
    try:
        result = r2_bridge.execute_command(command)
        
        if result.get('error'):
            return jsonify({
                "success": False,
                "error": result['error']
            }), 200
        
        output = result.get('output', '')
        
        return jsonify({
            "success": True,
            "output": output,
            "stderr": result.get('stderr', '')
        })
    except Exception as e:
        log.error(f"Error executing r2 command: {e}", exc_info=True)
        return jsonify({
            "success": False,
            "error": f"Failed to execute r2 command: {e}"
        }), 200

@app.route('/api/r2/load', methods=['POST'])
@token_required
def r2_load_file():
    data = request.get_json()
    if not data:
        return jsonify({"error": "JSON body required"}), 400
    job_id = data.get('job_id')
    
    if not job_id:
        return jsonify({"error": "Job ID required"}), 400
    
    try:
        _validate_job_id(job_id)
    except ValueError:
        return jsonify({"error": "Invalid job_id format"}), 400
    
    try:
        if not r2_bridge.check_r2_available():
            return jsonify({
                "success": False,
                "error": "Radare2 is not available on system PATH or configured directory.",
                "available": False
            }), 200
        
        import os
        data_dir = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), 'data')
        job_dir = os.path.join(data_dir, job_id)
        
        print(f"Looking for job directory: {job_dir}")
        print(f"Data directory: {data_dir}")
        print(f"Job ID: {job_id}")
        
        if not os.path.exists(job_dir):
            print(f"Job directory does not exist: {job_dir}")
            if os.path.exists(data_dir):
                print(f"Contents of data directory: {os.listdir(data_dir)}")
            return jsonify({"error": f"Job directory not found: {job_dir}"}), 404
        
        file_path = None
        files_in_dir = os.listdir(job_dir)
        print(f"Files in job directory: {files_in_dir}")
        
        skip_patterns = ['fontawesome', '.ttf', '.otf', '.woff', '.woff2', '.png', '.jpg', '.jpeg', '.gif', '.svg', '.ico']
        
        for file in files_in_dir:
            if any(pattern in file.lower() for pattern in skip_patterns):
                print(f"Skipping non-binary file: {file}")
                continue
                
            if file.endswith('.exe') or file.endswith('.dll') or file.endswith('.sys') or file.endswith('.bin') or file.endswith('.elf'):
                file_path = os.path.join(job_dir, file)
                print(f"Found binary file: {file_path}")
                break
        
        if not file_path:
            print(f"No binary file found in job directory. Available files: {files_in_dir}")
            return jsonify({"error": f"No binary file found in job directory. Available files: {files_in_dir}"}), 404
        
        print(f"Loading file into radare2: {file_path}")
        print(f"Using radare2 path: {r2_bridge.r2_path}")
        
        result = r2_bridge.load_file_only(file_path)
        
        print(f"Radare2 load result: {result}")
        
        if result.get('error'):
            return jsonify({
                "success": False,
                "error": result['error']
            }), 200
        
        entry_point = r2_bridge.get_entry_point()
        file_info = r2_bridge.get_file_info()
        
        return jsonify({
            "success": True,
            "file_path": file_path,
            "filename": os.path.basename(file_path),
            "entry_point": entry_point,
            "base_address": file_info.get('baddr') if file_info else None,
            "output": result.get('output', '')
        })
    except Exception as e:
        log.error(f"Error loading file into radare2: {e}", exc_info=True)
        return jsonify({
            "success": False,
            "error": f"Failed to load file into radare2: {e}"
        }), 200

@app.route('/api/r2/functions', methods=['GET'])
@token_required
def r2_get_functions():
    functions = r2_bridge.get_functions()
    return jsonify({"functions": functions})

@app.route('/api/jobs/<job_id>/functions', methods=['GET'])
@token_required
def get_job_functions(job_id):
    try:
        headers = {'X-API-Key': GHIDRA_API_KEY} if GHIDRA_API_KEY else {}
        response = requests.get(f"{GHIDRA_API_BASE}/jobs/{job_id}/functions", timeout=2, headers=headers)
        if response.ok:
            return jsonify(response.json())

        return jsonify({"functions": []}), 200
    except Exception as e:
        log.warning(f"Error in get_job_functions (Ghidra offline): {e}")
        return jsonify({"functions": [], "status": "offline_fallback"}), 200

@app.route('/api/r2/strings', methods=['GET'])
@token_required
def r2_get_strings():
    strings = r2_bridge.get_strings()
    return jsonify({"strings": strings})

@app.route('/api/r2/imports', methods=['GET'])
@token_required
def r2_get_imports():
    imports = r2_bridge.get_imports()
    return jsonify({"imports": imports})

@app.route('/api/r2/autonomous', methods=['POST'])
@token_required
def r2_autonomous_analyze():
    data = request.get_json()
    analysis_plan = data.get('plan', [])
    
    if not analysis_plan:
        return jsonify({"error": "Analysis plan required"}), 400
    
    result = r2_agent.autonomous_analyze(analysis_plan)
    return jsonify(result)

@app.route('/api/r2/summary', methods=['GET'])
@token_required
def r2_get_summary():
    summary = r2_agent.get_analysis_summary()
    return jsonify(summary)

@app.route('/api/r2/boundaries', methods=['GET', 'POST'])
@token_required
def r2_boundaries():
    if request.method == 'POST':
        data = request.get_json()
        r2_agent.set_boundaries(data)
        return jsonify({"success": True, "boundaries": r2_agent.boundaries})
    else:
        return jsonify({"boundaries": r2_agent.boundaries})

@app.route('/api/r2/asm/config', methods=['GET', 'POST'])
@token_required
def r2_asm_config():
    if request.method == 'POST':
        data = request.get_json()
        r2_bridge.set_asm_config(data)
        return jsonify({"success": True, "config": r2_bridge.get_asm_config()})
    else:
        return jsonify({"config": r2_bridge.get_asm_config()})

@app.route('/api/r2/asm/preset', methods=['POST'])
@token_required
def r2_asm_preset():
    data = request.get_json()
    preset = data.get('preset')
    
    if not preset:
        return jsonify({"error": "Preset name required"}), 400
    
    try:
        r2_bridge.apply_preset(preset)
        return jsonify({
            "success": True,
            "preset": preset,
            "config": r2_bridge.get_asm_config()
        })
    except ValueError as e:
        log.error(f"Invalid ASM preset: {e}", exc_info=True)
        return jsonify({"error": "Invalid ASM preset"}), 400
    except Exception as e:
        log.error(f"Error in r2_asm_preset: {e}", exc_info=True)
        return jsonify({"error": "Failed to apply ASM preset"}), 500

@app.route('/api/r2/disasm/function', methods=['POST'])
@token_required
def r2_disasm_function():
    data = request.get_json()
    function_name = data.get('function_name')
    enhanced = data.get('enhanced', True)
    
    if not function_name:
        return jsonify({"error": "Function name required"}), 400
    
    result = r2_bridge.disassemble_function(function_name, enhanced=enhanced)
    return jsonify({"output": result})

@app.route('/api/r2/disasm/range', methods=['POST'])
@token_required
def r2_disasm_range():
    data = request.get_json()
    start_addr = data.get('start_addr')
    end_addr = data.get('end_addr')
    enhanced = data.get('enhanced', True)
    
    if not start_addr or not end_addr:
        return jsonify({"error": "Start and end addresses required"}), 400
    
    result = r2_bridge.disassemble_range(start_addr, end_addr, enhanced=enhanced)
    return jsonify({"output": result})

@app.route('/api/r2/disasm/graph', methods=['POST'])
@token_required
def r2_disasm_graph():
    data = request.get_json()
    function_name = data.get('function_name')
    
    if not function_name:
        return jsonify({"error": "Function name required"}), 400
    
    result = r2_bridge.disassemble_with_graph(function_name)
    return jsonify({"output": result})

@app.route('/api/asm/analyze', methods=['POST'])
@token_required
def analyze_asm_code():
    data = request.get_json()
    code = data.get('code')
    job_id = data.get('job_id')
    custom_prompt = data.get('prompt')
    
    if not code:
        return jsonify({"error": "Code required"}), 400
    
    try:
        security_keywords = ['vulnerability', 'exploit', 'buffer overflow', 'shellcode', 'malware', 'injection', 'rop', 'stack']
        is_security_related = any(keyword.lower() in code.lower() for keyword in security_keywords)
        
        from ghidra_assistant import GhidraAssistant
        ghidra_assistant = GhidraAssistant()
        
        if custom_prompt:
            prompt = custom_prompt
        else:
            prompt = f"""Analyze the following assembly code and provide a detailed technical analysis in the following structured format:

## Analysis Summary
[Brief overview of what the code does]

## Security Findings
[Any security vulnerabilities, risks, or concerns]

## Code Structure
[Detailed breakdown of instructions, control flow, and data flow]

## Chat History
[Context about previous analysis if applicable]

---

Code to analyze:
{code}

Please provide a comprehensive analysis covering:
1. What this code does (summary)
2. The function and purpose of each instruction
3. Any potential security implications (security findings)
4. Control flow and data flow analysis (code structure)
5. Recommendations for further analysis"""

        analysis = ghidra_assistant.analyze_code(prompt, job_id)
        
        return jsonify({
            "success": True,
            "analysis": analysis,
            "is_security_related": is_security_related
        })
    except Exception as e:
        log.error(f"Error analyzing ASM code: {e}", exc_info=True)
        return jsonify({
            "success": False,
            "error": "Failed to analyze ASM code"
        }), 500

def transform_memory_data(data):
    if not data or 'sections' not in data:
        return data
    
    transformed_sections = []
    total_size = 0
    base_address = None
    
    for section in data['sections']:
       
        start_addr = int(section.get('start', '0x0'), 16)
        end_addr = int(section.get('end', '0x0'), 16)
        size = section.get('size', end_addr - start_addr)
        
       
        if base_address is None or start_addr < base_address:
            base_address = start_addr
        
        total_size += size
        
       
        perms = section.get('permissions', {})
        perm_str = ''
        perm_str += 'R' if perms.get('read', False) else '-'
        perm_str += 'W' if perms.get('write', False) else '-'
        perm_str += 'X' if perms.get('execute', False) else '-'
        
        transformed_sections.append({
            'name': section.get('name', 'unknown'),
            'address': start_addr,
            'size': size,
            'permissions': perm_str,
            'type': section.get('type', 'unknown')
        })
    
    return {
        'sections': transformed_sections,
        'total_size': total_size,
        'base_address': base_address,
        'architecture': data.get('architecture', 'Unknown')
    }

@app.route('/api/jobs/<job_id>/memory', methods=['GET'])
@token_required
def get_memory_layout(job_id):
    print(f"[Memory Layout] Called for job_id: {job_id}")
    try:

        headers = {'X-API-Key': GHIDRA_API_KEY} if GHIDRA_API_KEY else {}
        response = requests.get(f"{GHIDRA_API_BASE}/results/{job_id}/memory", timeout=5, headers=headers)
        print(f"[Memory Layout] Ghidra API response status: {response.status_code}")
        if response.ok:
            data = response.json()
            transformed = transform_memory_data(data)
            print(f"[Memory Layout] Transformed data has sections: {bool(transformed and 'sections' in transformed and transformed['sections'])}")
            if transformed and 'sections' in transformed and transformed['sections']:
                print(f"[Memory Layout] Returning transformed data with {len(transformed['sections'])} sections")
                return jsonify(transformed)
        
       
        print(f"[Memory Layout] Trying to read from memory_layout.json file")
        import os
        jobs_dir = os.path.join(os.path.dirname(os.path.dirname(__file__)), 'data')
        job_path = os.path.join(jobs_dir, job_id)
        memory_file = os.path.join(job_path, 'artifacts', 'memory_layout.json')
        
        if os.path.exists(memory_file):
            print(f"[Memory Layout] Found memory_layout.json file")
            with open(memory_file, 'r') as f:
                memory_data = json.load(f)
            transformed = transform_memory_data(memory_data)
            if transformed and 'sections' in transformed and transformed['sections']:
                print(f"[Memory Layout] Returning file data with {len(transformed['sections'])} sections")
                return jsonify(transformed)
        
      
        print(f"[Memory Layout] Returning fallback mock data")
        return jsonify({
            "base_address": 0x400000,
            "total_size": 1048576,
            "architecture": "Unknown",
            "sections": [
                {"name": ".text", "address": 0x400000, "size": 4096, "permissions": "r-x", "type": "code"},
                {"name": ".data", "address": 0x401000, "size": 4096, "permissions": "rw-", "type": "data"},
                {"name": ".bss", "address": 0x402000, "size": 4096, "permissions": "rw-", "type": "bss"}
            ]
        })
    except Exception as e:
        print(f"[Memory Layout] Error in get_memory_layout: {e}")
        
        return jsonify({
            "base_address": 0x400000,
            "total_size": 1048576,
            "architecture": "Unknown",
            "sections": [
                {"name": ".text", "address": 0x400000, "size": 4096, "permissions": "r-x", "type": "code"}
            ]
        })

@app.route('/api/jobs/<job_id>/memory/<path:section_name>/hex', methods=['GET'])
@token_required
def get_memory_hex_dump(job_id, section_name):
    try:
        import os
        
        headers = {'X-API-Key': GHIDRA_API_KEY} if GHIDRA_API_KEY else {}
        response = requests.get(f"{GHIDRA_API_BASE}/results/{job_id}/memory/{section_name}/hex", timeout=5, headers=headers)
        if response.ok:
            return jsonify(response.json())
        
        jobs_dir = os.path.join(os.path.dirname(os.path.dirname(__file__)), 'data')
        job_path = os.path.join(jobs_dir, job_id)
        memory_file = os.path.join(job_path, 'artifacts', 'memory_layout.json')
        
        if not os.path.exists(memory_file):
            return jsonify({
                "bytes": [],
                "size": 0,
                "section": section_name,
                "error": "Memory layout file not found"
            })
        
        with open(memory_file, 'r') as f:
            memory_data = json.load(f)
        
        section = None
        for sec in memory_data.get('sections', []):
            if sec.get('name') == section_name:
                section = sec
                break
        
        if not section:
            return jsonify({
                "bytes": [],
                "size": 0,
                "section": section_name,
                "error": "Section not found in memory layout"
            })
        
        binary_file = None
        for file in os.listdir(job_path):
            if file.endswith('.exe') or file.endswith('.dll') or file.endswith('.bin'):
                binary_file = os.path.join(job_path, file)
                break
        
        if not binary_file or not os.path.exists(binary_file):
            return jsonify({
                "bytes": [],
                "size": 0,
                "section": section_name,
                "error": "Binary file not found"
            })
        
        start_addr = section.get('start', '0x0')
        end_addr = section.get('end', '0x0')
        size = section.get('size', 0)
        
        try:
            start_offset = int(start_addr, 16)
            end_offset = int(end_addr, 16)
        except:
            start_offset = 0
            end_offset = size
        
        with open(binary_file, 'rb') as f:
            f.seek(start_offset)
            bytes_data = f.read(min(end_offset - start_offset, 16384))
        
        bytes_list = list(bytes_data)
        
        return jsonify({
            "bytes": bytes_list,
            "size": len(bytes_list),
            "section": section_name,
            "source": "binary_file"
        })

    except Exception as e:
        log.error(f"Error in get_memory_hex_dump: {e}", exc_info=True)
        return jsonify({"error": "Failed to retrieve memory hex dump"}), 500

@app.route('/api/jobs/<job_id>/memory/analysis', methods=['GET'])
@token_required
def get_memory_analysis(job_id):
    try:
        import os
        import math
        
        jobs_dir = os.path.join(os.path.dirname(os.path.dirname(__file__)), 'data')
        job_path = os.path.join(jobs_dir, job_id)
        memory_file = os.path.join(job_path, 'artifacts', 'memory_layout.json')
        
        if not os.path.exists(memory_file):
            return jsonify({"error": "Memory layout file not found"}), 404
        
        with open(memory_file, 'r') as f:
            memory_data = json.load(f)
        
        sections = memory_data.get('sections', [])
        analysis = {
            "total_sections": len(sections),
            "total_size": 0,
            "sections_by_type": {},
            "sections_by_permission": {},
            "entropy_analysis": [],
            "address_ranges": []
        }
        
        binary_file = None
        for file in os.listdir(job_path):
            if file.endswith('.exe') or file.endswith('.dll') or file.endswith('.bin'):
                binary_file = os.path.join(job_path, file)
                break
        
        for section in sections:
            size = section.get('size', 0)
            section_type = section.get('type', 'unknown')
            permissions = section.get('permissions', '')
            
          
            if isinstance(permissions, dict):
                perm_str = ''
                if permissions.get('read') or permissions.get('r'):
                    perm_str += 'R'
                if permissions.get('write') or permissions.get('w'):
                    perm_str += 'W'
                if permissions.get('execute') or permissions.get('x'):
                    perm_str += 'X'
                permissions = perm_str or '---'
            
            analysis['total_size'] += size
            
            analysis['sections_by_type'][section_type] = analysis['sections_by_type'].get(section_type, 0) + 1
            
            analysis['sections_by_permission'][permissions] = analysis['sections_by_permission'].get(permissions, 0) + 1
            
            if binary_file and size > 0:
                try:
                    start_addr = section.get('start', '0x0')
                    end_addr = section.get('end', '0x0')
                    start_offset = int(start_addr, 16)
                    end_offset = int(end_addr, 16)
                    
                    with open(binary_file, 'rb') as f:
                        f.seek(start_offset)
                        bytes_data = f.read(min(end_offset - start_offset, 8192))
                    
                    if len(bytes_data) > 0:
                        byte_counts = [0] * 256
                        for byte in bytes_data:
                            byte_counts[byte] += 1
                        
                        entropy = 0
                        for count in byte_counts:
                            if count > 0:
                                probability = count / len(bytes_data)
                                entropy -= probability * math.log2(probability)
                        
                        analysis['entropy_analysis'].append({
                            "section": section.get('name'),
                            "entropy": entropy,
                            "size": len(bytes_data),
                            "is_encrypted": entropy > 7.5
                        })
                except Exception as e:
                    print(f"Error calculating entropy for section {section.get('name')}: {e}")
            
            analysis['address_ranges'].append({
                "section": section.get('name'),
                "start": section.get('start'),
                "end": section.get('end'),
                "size": size
            })
        
        return jsonify(analysis)

    except Exception as e:
        log.error(f"Error in get_memory_analysis: {e}", exc_info=True)
        return jsonify({"error": "Failed to retrieve memory analysis"}), 500

@app.route('/api/jobs/<job_id>/memory/strings', methods=['GET'])
@token_required
def get_memory_strings(job_id):
    try:
        import os
        import re
        
        min_length = int(request.args.get('min_length', 4))
        section_name = request.args.get('section', None)
        
        jobs_dir = os.path.join(os.path.dirname(os.path.dirname(__file__)), 'data')
        job_path = os.path.join(jobs_dir, job_id)
        memory_file = os.path.join(job_path, 'artifacts', 'memory_layout.json')
        
        if not os.path.exists(memory_file):
            return jsonify({"error": "Memory layout file not found"}), 404
        
        with open(memory_file, 'r') as f:
            memory_data = json.load(f)
        
        sections = memory_data.get('sections', [])
        
        if section_name:
            sections = [s for s in sections if s.get('name') == section_name]
        
        binary_file = None
        for file in os.listdir(job_path):
            if file.endswith('.exe') or file.endswith('.dll') or file.endswith('.bin'):
                binary_file = os.path.join(job_path, file)
                break
        
        if not binary_file:
            return jsonify({"error": "Binary file not found"}), 404
        
        strings = []
        
        for section in sections:
            try:
                start_addr = section.get('start', '0x0')
                end_addr = section.get('end', '0x0')
                start_offset = int(start_addr, 16)
                end_offset = int(end_addr, 16)
                
                with open(binary_file, 'rb') as f:
                    f.seek(start_offset)
                    bytes_data = f.read(min(end_offset - start_offset, 1048576))
                
                current_string = []
                current_offset = 0
                
                for byte in bytes_data:
                    if 32 <= byte <= 126:
                        current_string.append(chr(byte))
                    else:
                        if len(current_string) >= min_length:
                            string_value = ''.join(current_string)
                            strings.append({
                                "address": hex(start_offset + current_offset - len(current_string)),
                                "string": string_value,
                                "length": len(current_string),
                                "encoding": "ASCII",
                                "section": section.get('name')
                            })
                        current_string = []
                    current_offset += 1
                
                if len(current_string) >= min_length:
                    string_value = ''.join(current_string)
                    strings.append({
                        "address": hex(start_offset + current_offset - len(current_string)),
                        "string": string_value,
                        "length": len(current_string),
                        "encoding": "ASCII",
                        "section": section.get('name')
                    })
                    
            except Exception as e:
                print(f"Error extracting strings from section {section.get('name')}: {e}")
                continue
        
        return jsonify({
            "strings": strings,
            "count": len(strings),
            "min_length": min_length
        })

    except Exception as e:
        log.error(f"Error in get_memory_strings: {e}", exc_info=True)
        return jsonify({"error": "Failed to retrieve memory strings"}), 500

@app.route('/api/jobs/<job_id>/memory/<address>/xref', methods=['GET'])
@token_required
def get_memory_xref(job_id, address):
    try:
        xref_type = request.args.get('type', 'all')
        
        headers = {'X-API-Key': GHIDRA_API_KEY} if GHIDRA_API_KEY else {}
        response = requests.post(f"{GHIDRA_API_BASE}/tools/get_xrefs", 
                                json={"job_id": job_id, "addr": address}, 
                                timeout=5, headers=headers)
        
        if response.ok:
            try:
                data = response.json()
                return jsonify({
                    "address": address,
                    "calls_to": data.get("callers", []),
                    "calls_from": data.get("callees", []),
                    "data_refs": data.get("data_refs", []),
                    "total_refs": len(data.get("callers", [])) + len(data.get("callees", [])) + len(data.get("data_refs", []))
                })
            except Exception as e:
                print(f"Error parsing JSON from Ghidra API: {e}")
                return jsonify({
                    "address": address,
                    "calls_to": [],
                    "calls_from": [],
                    "data_refs": [],
                    "total_refs": 0,
                    "error": "Failed to parse cross-reference data"
                })
        
        return jsonify({
            "address": address,
            "calls_to": [],
            "calls_from": [],
            "data_refs": [],
            "total_refs": 0,
            "error": "No cross-reference data available"
        })

    except Exception as e:
        log.error(f"Error in get_memory_xref: {e}", exc_info=True)
        return jsonify({"error": "Failed to retrieve memory xref"}), 500

@app.route('/api/jobs/<job_id>/memory/compare/<path:section1>/<path:section2>', methods=['GET'])
@token_required
def compare_memory_sections(job_id, section1, section2):
    try:
        import os
        import re
        job_id = re.sub(r'[^a-zA-Z0-9_-]', '', job_id)

        log.info(f"[Memory Compare] Called for job_id: {job_id}, sections: {section1} vs {section2}")

        jobs_dir = os.path.join(os.path.dirname(os.path.dirname(__file__)), 'data')
        job_path = os.path.join(jobs_dir, job_id)

        if not os.path.exists(job_path):
            log.error(f"[Memory Compare] Job directory not found: {job_path}")
            return jsonify({"error": "Job not found", "details": f"Job ID {job_id} does not exist"}), 404

        memory_file = os.path.join(job_path, 'artifacts', 'memory_layout.json')

        if not os.path.exists(memory_file):
            log.error(f"[Memory Compare] Memory layout file not found: {memory_file}")
            return jsonify({"error": "Memory layout file not found", "details": "Run analysis first to generate memory layout"}), 404

        with open(memory_file, 'r') as f:
            memory_data = json.load(f)

        sections = memory_data.get('sections', [])
        log.info(f"[Memory Compare] Found {len(sections)} sections in memory layout")

        sec1 = next((s for s in sections if s.get('name') == section1), None)
        sec2 = next((s for s in sections if s.get('name') == section2), None)

        if not sec1:
            available = [s.get('name') for s in sections]
            log.error(f"[Memory Compare] Section1 '{section1}' not found. Available: {available}")
            return jsonify({"error": f"Section '{section1}' not found", "details": f"Available sections: {available}"}), 404

        if not sec2:
            available = [s.get('name') for s in sections]
            log.error(f"[Memory Compare] Section2 '{section2}' not found. Available: {available}")
            return jsonify({"error": f"Section '{section2}' not found", "details": f"Available sections: {available}"}), 404

        binary_file = None
        for file in os.listdir(job_path):
            if file.endswith(('.exe', '.dll', '.bin', '.elf', '.so', '.o')):
                binary_file = os.path.join(job_path, file)
                break

        if not binary_file:
            log.error(f"[Memory Compare] Binary file not found in {job_path}")
            return jsonify({"error": "Binary file not found", "details": "No binary file found in job directory"}), 404

        MAX_SECTION_SIZE = 10485760

        def read_section_bytes(section):
            start_addr = section.get('start', section.get('address', '0x0'))
            end_addr = section.get('end', '0x0')

            if isinstance(start_addr, str):
                start_offset = int(start_addr, 16)
            else:
                start_offset = int(start_addr)

            if end_addr and end_addr != '0x0':
                if isinstance(end_addr, str):
                    end_offset = int(end_addr, 16)
                else:
                    end_offset = int(end_addr)
            else:
                size = section.get('size', section.get('virtual_size', 0))
                end_offset = start_offset + size

            section_size = end_offset - start_offset

            if section_size > MAX_SECTION_SIZE:
                raise ValueError(f"Section too large: {section_size} bytes (max {MAX_SECTION_SIZE})")

            if section_size <= 0:
                raise ValueError(f"Invalid section size: {section_size}")

            with open(binary_file, 'rb') as f:
                f.seek(start_offset)
                return f.read(section_size)

        try:
            bytes1 = read_section_bytes(sec1)
            bytes2 = read_section_bytes(sec2)
        except ValueError as ve:
            log.error(f"[Memory Compare] Error reading section bytes: {ve}")
            return jsonify({"error": str(ve)}), 400

        min_length = min(len(bytes1), len(bytes2))
        max_length = max(len(bytes1), len(bytes2))

        matching_bytes = 0
        different_bytes = []

        for i in range(min_length):
            if bytes1[i] == bytes2[i]:
                matching_bytes += 1
            else:
                different_bytes.append({
                    "offset": i,
                    "section1_byte": hex(bytes1[i]),
                    "section2_byte": hex(bytes2[i])
                })

        similarity = (matching_bytes / max_length * 100) if max_length > 0 else 0

        log.info(f"[Memory Compare] Comparison complete. Similarity: {similarity:.2f}%")

        return jsonify({
            "section1": {
                "name": section1,
                "size": len(bytes1),
                "start": sec1.get('start', sec1.get('address')),
                "end": sec1.get('end')
            },
            "section2": {
                "name": section2,
                "size": len(bytes2),
                "start": sec2.get('start', sec2.get('address')),
                "end": sec2.get('end')
            },
            "comparison": {
                "total_bytes_compared": min_length,
                "matching_bytes": matching_bytes,
                "different_bytes": len(different_bytes),
                "similarity_percentage": round(similarity, 2),
                "differences": different_bytes[:100]
            }
        })

    except Exception as e:
        log.error(f"[Memory Compare] Error in compare_memory_sections: {e}", exc_info=True)
        return jsonify({"error": "Failed to compare memory sections", "details": str(e)}), 500

@app.route('/api/jobs/<job_id>/memory/pattern/search', methods=['POST'])
@token_required
def search_memory_pattern(job_id):
    try:
        import os
        import re
        job_id = re.sub(r'[^a-zA-Z0-9_-]', '', job_id)
        
        data = request.get_json()
        pattern = data.get('pattern', '')
        pattern_type = data.get('pattern_type', 'hex')
        section_name = data.get('section', None)
        
        if not pattern:
            return jsonify({"error": "Pattern is required"}), 400
        
        if not isinstance(pattern, str):
            return jsonify({"error": "Pattern must be a string"}), 400
        
        jobs_dir = os.path.join(os.path.dirname(os.path.dirname(__file__)), 'data')
        job_path = os.path.join(jobs_dir, job_id)
        memory_file = os.path.join(job_path, 'artifacts', 'memory_layout.json')
        
        if not os.path.exists(memory_file):
            return jsonify({"error": "Memory layout file not found"}), 404
        
        with open(memory_file, 'r') as f:
            memory_data = json.load(f)
        
        sections = memory_data.get('sections', [])
        
        if section_name:
            sections = [s for s in sections if s.get('name') == section_name]
        
        binary_file = None
        for file in os.listdir(job_path):
            if file.endswith('.exe') or file.endswith('.dll') or file.endswith('.bin'):
                binary_file = os.path.join(job_path, file)
                break
        
        if not binary_file:
            return jsonify({"error": "Binary file not found"}), 404
        
        results = []
        
        if pattern_type == 'hex':
            try:
                pattern_bytes = bytes.fromhex(pattern.replace(' ', ''))
            except ValueError:
                return jsonify({"error": "Invalid hex pattern"}), 400
        elif pattern_type == 'regex':
            try:
                regex_pattern = re.compile(pattern.encode('utf-8'))
            except Exception:
                return jsonify({"error": "Invalid regex pattern"}), 400
            pattern_bytes = None
        elif pattern_type == 'wildcard':
            try:
                wildcard_pattern = pattern.replace(' ', '').replace('??', '.')
                regex_pattern = re.compile(wildcard_pattern.encode('utf-8'))
            except Exception:
                return jsonify({"error": "Invalid wildcard pattern"}), 400
            pattern_bytes = None
        else:
            return jsonify({"error": "Invalid pattern type"}), 400
        
        MAX_SECTION_SIZE = 10485760
        
        for section in sections:
            try:
                start_addr = section.get('start', '0x0')
                end_addr = section.get('end', '0x0')
                start_offset = int(start_addr, 16)
                end_offset = int(end_addr, 16)
                section_size = end_offset - start_offset
                
                if section_size > MAX_SECTION_SIZE:
                    print(f"Skipping section {section.get('name')}: too large ({section_size} bytes)")
                    continue
                
                with open(binary_file, 'rb') as f:
                    f.seek(start_offset)
                    bytes_data = f.read(section_size)
                
                if pattern_type == 'hex' and pattern_bytes:
                    pattern_len = len(pattern_bytes)
                    for i in range(len(bytes_data) - pattern_len + 1):
                        if bytes_data[i:i+pattern_len] == pattern_bytes:
                            results.append({
                                "section": section.get('name'),
                                "address": hex(start_offset + i),
                                "matched_bytes": [hex(b) for b in bytes_data[i:i+pattern_len]],
                                "context": [hex(b) for b in bytes_data[max(0, i-4):i+pattern_len+4]]
                            })
                elif pattern_type in ['regex', 'wildcard']:
                    for match in regex_pattern.finditer(bytes_data):
                        matched_bytes = match.group()
                        results.append({
                            "section": section.get('name'),
                            "address": hex(start_offset + match.start()),
                            "matched_bytes": [hex(b) for b in matched_bytes],
                            "context": [hex(b) for b in bytes_data[max(0, match.start()-4):match.end()+4]]
                        })
                
            except Exception as e:
                print(f"Error searching section {section.get('name')}: {e}")
                continue
        
        return jsonify({
            "pattern": pattern,
            "pattern_type": pattern_type,
            "matches": results,
            "count": len(results)
        })

    except Exception as e:
        log.error(f"Error in search_memory_pattern: {e}", exc_info=True)
        return jsonify({"error": "Failed to search memory pattern"}), 500

@app.route('/api/remote/health', methods=['GET'])
@token_required
def remote_health():
    return jsonify({
        "status": "healthy",
        "version": "1.0.0",
        "collaboration_enabled": True
    })

@app.route('/api/remote/server/status', methods=['GET'])
@token_required
def remote_server_status():
    try:
        ghidra_online = False
        try:
            headers = {'X-API-Key': GHIDRA_API_KEY} if GHIDRA_API_KEY else {}
            response = requests.get(f"{GHIDRA_API_BASE}/jobs", timeout=2, headers=headers)
            if response.ok:
                ghidra_online = True
        except:
            pass
        
        return jsonify({
            "status": "online",
            "ghidra_online": ghidra_online,
            "collaboration_enabled": True,
            "version": "1.0.0"
        })
    except Exception as e:
        log.error(f"Error in remote_server_status: {e}", exc_info=True)
        return jsonify({"error": "Failed to retrieve remote server status"}), 500

@app.route('/api/remote/jobs', methods=['GET'])
@token_required
def get_remote_jobs():
    try:
        import os
        import json
        jobs = []
        data_dir = os.path.join(os.path.dirname(os.path.dirname(__file__)), 'data')

        if os.path.exists(data_dir):
            for job_id in os.listdir(data_dir):
              
                if job_id == 'vector_db':
                    continue
                job_path = os.path.join(data_dir, job_id)
                if os.path.isdir(job_path):

                    local_filename = None
                    local_status = None

                   
                    try:
                        for file in os.listdir(job_path):
                            if file.endswith('.exe') or file.endswith('.sys') or file.endswith('.dll') or file.endswith('.bin'):
                                local_filename = file
                                break
                    except Exception as e:
                        print(f"Error scanning directory {job_id}: {e}")

                    if not local_filename:
                        status_file = os.path.join(job_path, 'status.json')
                        if os.path.exists(status_file):
                            try:
                                with open(status_file, 'r') as f:
                                    status_data = json.load(f)
                                    local_filename = status_data.get('filename')
                                    local_status = status_data.get('status')
                            except Exception as e:
                                print(f"Error reading status.json for {job_id}: {e}")

                    try:
                        status_response = requests.get(f"{GHIDRA_API_BASE}/status/{job_id}", timeout=2)
                        if status_response.ok:
                            status_data = status_response.json()
                            status = status_data.get('status', local_status or 'done')
                            filename = status_data.get('filename', local_filename or job_id)
                        else:
                            status = local_status or 'done'
                            filename = local_filename or job_id
                    except:
                        status = local_status or 'done'
                        filename = local_filename or job_id

                    jobs.append({
                        "job_id": job_id,
                        "filename": filename,
                        "status": status,
                        "connected_users": len(room_users.get(job_id, []))
                    })

        return jsonify({"jobs": jobs})
    except Exception as e:
        log.error(f"Error in get_remote_jobs: {e}", exc_info=True)
        return jsonify({"error": "Failed to retrieve remote jobs"}), 500

@app.route('/api/remote/room/<job_id>/users', methods=['GET'])
@token_required
def get_room_users(job_id):
    try:
        if job_id not in room_users:
            return jsonify({"users": []})
        users_list = [
            {
                'user_id': uid,
                'username': udata.get('username', 'Anonymous'),
                'joined_at': udata.get('joined_at')
            }
            for uid, udata in room_users[job_id].items()
        ]
        return jsonify({"users": users_list})
    except Exception as e:
        log.error(f"Error in get_users: {e}", exc_info=True)
        return jsonify({"error": "Failed to retrieve users"}), 500

@app.route('/api/remote/api-keys', methods=['GET'])
@admin_required
def get_api_keys():
    masked_keys = [
        f"{k[:6]}...{k[-4:]}" if len(k) > 10 else "***"
        for k in VALID_API_KEYS
    ]
    return jsonify({
        "api_keys": masked_keys,
        "count": len(VALID_API_KEYS)
    })

@app.route('/api/remote/api-keys', methods=['POST'])
@admin_required
def create_api_key():
    new_key = generate_api_key()
    VALID_API_KEYS.add(new_key)
    return jsonify({
        "api_key": new_key,
        "message": "New API key generated successfully"
    }), 201

@app.route('/api/remote/api-keys/<key>', methods=['DELETE'])
@admin_required
def delete_api_key(key):
    if key in VALID_API_KEYS:
        VALID_API_KEYS.remove(key)
        return jsonify({"message": "API key revoked successfully"})
    return jsonify({"error": "API key not found"}), 404

collaboration_rooms = {}
room_users = {}
connected_clients = {}

@socketio.on('connect')
def handle_connect():
    console.print(f"[green][OK]Client connected: {request.sid}[/green]")
    connected_clients[request.sid] = {
        'username': 'Anonymous',
        'connected_at': datetime.datetime.now().isoformat(),
        'mode': 'client'
    }
    emit('connected', {
        'message': 'Connected to AI Reverse Engineering Server',
        'user_id': request.sid
    })

@socketio.on('disconnect')
def handle_disconnect():
    console.print(f"[yellow][OK]Client disconnected: {request.sid}[/yellow]")
    for room_id in list(room_users.keys()):
        for user_id in list(room_users[room_id].keys()):
            if user_id == request.sid:
                username = room_users[room_id][user_id].get('username', 'Anonymous')
                del room_users[room_id][user_id]
                emit('user_left', {
                    'user_id': user_id,
                    'username': username,
                    'job_id': room_id,
                    'available_jobs': get_available_jobs()
                }, room=room_id)

             
                users_list = [
                    {
                        'user_id': uid,
                        'username': udata.get('username', 'Anonymous'),
                        'joined_at': udata.get('joined_at')
                    }
                    for uid, udata in room_users[room_id].items()
                ]
                emit('room_users', {
                    'job_id': room_id,
                    'users': users_list
                }, room=room_id)
                break
    
    if request.sid in connected_clients:
        del connected_clients[request.sid]

@socketio.on('collaboration_auth')
def handle_collaboration_auth(data):
    if not isinstance(data, dict):
        emit('auth_error', {'error': 'Invalid request format'})
        return False

    username = data.get('username', 'Anonymous')
    api_key = data.get('api_key')
    token = data.get('token')
    mode = data.get('mode', 'client')

    authenticated = False
    auth_username = None

    if token:
        try:
            user_id = auth_manager.verify_token(token)
            if user_id:
                user = User.query.get(user_id)
                if user and user.is_active:
                    authenticated = True
                    auth_username = user.username
                    print(f'[Remote] Authenticated via JWT token: username={auth_username}')
        except Exception as e:
            print(f'[Remote] JWT token validation failed: {e}')

    if not authenticated and api_key:
        if validate_api_key(api_key):
            authenticated = True
            auth_username = username if username and username != 'Anonymous' else 'API-Client'
            print(f'[Remote] Authenticated via API key: username={auth_username}')

    if not authenticated:
        print('[Remote] Auth failed: Authentication required')
        emit('auth_error', {'error': 'Authentication failed: Valid JWT token or API key required'})
        return False

    username = auth_username
    if request.sid not in connected_clients:
        connected_clients[request.sid] = {}
    connected_clients[request.sid]['username'] = username
    connected_clients[request.sid]['mode'] = mode
    connected_clients[request.sid]['api_key'] = api_key

    print(f'[Remote] Auth success: user_id={request.sid}, username={username}')
    emit('auth_success', {
        'user_id': request.sid,
        'username': username,
        'mode': mode,
        'server_status': {
            'total_clients': len(connected_clients),
            'active_rooms': len([r for r in room_users.keys() if len(room_users[r]) > 0])
        }
    })

    emit('job_list', {
        'jobs': get_available_jobs()
    })

    return True

@socketio.on('join_room')
def handle_join_room(data):
    print(f'[Remote] Join room request: job_id={data.get("job_id")}, user_id={data.get("user_id")}')
    job_id = data.get('job_id')
    user_id = data.get('user_id', request.sid)
    
    if not job_id:
        return
    
    from flask_socketio import join_room
    join_room(job_id)
    
    if job_id not in room_users:
        room_users[job_id] = {}
    
    username = data.get('username', 'Anonymous')
    if request.sid in connected_clients:
        username = connected_clients[request.sid].get('username', username)
    
    user_already_in_room = user_id in room_users.get(job_id, {})
    
    room_users[job_id][user_id] = {
        'username': username,
        'joined_at': datetime.datetime.now().isoformat()
    }
    
    if not user_already_in_room:
        print(f'[Remote] Emitting user_joined to room {job_id}')
        emit('user_joined', {
            'user_id': user_id,
            'username': username,
            'job_id': job_id,
            'available_jobs': get_available_jobs()
        }, room=job_id, include_self=False)
    
    users_list = [
        {
            'user_id': uid,
            'username': udata.get('username', 'Anonymous'),
            'joined_at': udata.get('joined_at')
        }
        for uid, udata in room_users[job_id].items()
    ]
    print(f"[Remote] Emitting room_users for job {job_id}, users: {users_list}")
    emit('room_users', {
        'job_id': job_id,
        'users': users_list
    }, room=job_id, include_self=True)
    
    print(f"[Remote] User {user_id} ({username}) joined room {job_id}")

@socketio.on('leave_room')
def handle_leave_room(data):
    print(f'[Remote] Leave room request: job_id={data.get("job_id")}, user_id={data.get("user_id")}')
    job_id = data.get('job_id')
    user_id = data.get('user_id', request.sid)

    if not job_id:
        return

    from flask_socketio import leave_room
    leave_room(job_id)

    if job_id in room_users and user_id in room_users[job_id]:
        username = room_users[job_id][user_id].get('username', 'Anonymous')
        del room_users[job_id][user_id]

        emit('user_left', {
            'user_id': user_id,
            'username': username,
            'job_id': job_id,
            'available_jobs': get_available_jobs()
        }, room=job_id)

       
        users_list = [
            {
                'user_id': uid,
                'username': udata.get('username', 'Anonymous'),
                'joined_at': udata.get('joined_at')
            }
            for uid, udata in room_users[job_id].items()
        ]
        emit('room_users', {
            'job_id': job_id,
            'users': users_list
        }, room=job_id)

    print(f"User {user_id} left room {job_id}")

@socketio.on('request_server_status')
def handle_server_status_request():
    total_clients = len(connected_clients)
    active_rooms = len([r for r in room_users.keys() if len(room_users[r]) > 0])
    
    emit('server_status', {
        'total_clients': total_clients,
        'active_rooms': active_rooms,
        'room_details': {
            room_id: {
                'connected_users': len(users),
                'users': [{'id': uid, 'username': data.get('username', 'Anonymous')} 
                         for uid, data in users.items()]
            }
            for room_id, users in room_users.items()
        }
    })

@socketio.on('request_jobs')
def handle_request_jobs():
    """Handle request for jobs list (for client mode synchronization)"""
    emit('job_list', {
        'jobs': get_available_jobs()
    })

@socketio.on('chat_message')
def handle_chat_message(data):
    
    job_id = data.get('job_id')
    message = data.get('message')
    user_id = data.get('user_id', request.sid)
    
    if not job_id or not message:
        return
    
    username = 'Anonymous'
    if job_id in room_users and user_id in room_users[job_id]:
        username = room_users[job_id][user_id].get('username', 'Anonymous')
    
    emit('chat_message', {
        'user_id': user_id,
        'username': username,
        'message': message,
        'timestamp': datetime.datetime.now().isoformat()
    }, room=job_id)

@socketio.on('job_update')
def handle_job_update(data):
    
    job_id = data.get('job_id')
    update_type = data.get('update_type')
    update_data = data.get('data')
    
    if not job_id:
        return
    
    emit('job_update', {
        'job_id': job_id,
        'update_type': update_type,
        'data': update_data,
        'timestamp': datetime.datetime.now().isoformat()
    }, room=job_id)

@socketio.on('cursor_update')
def handle_cursor_update(data):
   
    job_id = data.get('job_id')
    cursor_type = data.get('type')
    cursor_data = data.get('data')
    
    if not job_id:
        return
    
    username = 'Anonymous'
    if request.sid in connected_clients:
        username = connected_clients[request.sid].get('username', 'Anonymous')
    
    emit('cursor_update', {
        'user_id': request.sid,
        'username': username,
        'job_id': job_id,
        'type': cursor_type,
        'data': cursor_data,
        'timestamp': datetime.datetime.now().isoformat()
    }, room=job_id, include_self=False)

def get_available_jobs():
    try:
        import json
        jobs_dir = os.path.join(os.path.dirname(os.path.dirname(__file__)), 'data')
        if not os.path.exists(jobs_dir):
            return []

        jobs = []
        for job_id in os.listdir(jobs_dir):
            if job_id == 'vector_db':
                continue
            job_path = os.path.join(jobs_dir, job_id)
            if os.path.isdir(job_path):
                local_filename = None
                local_status = None

         
                try:
                    for file in os.listdir(job_path):
                        if file.endswith('.exe') or file.endswith('.sys') or file.endswith('.dll') or file.endswith('.bin'):
                            local_filename = file
                            break
                except Exception as e:
                    print(f"Error scanning directory {job_id}: {e}")

              
                if not local_filename:
                    status_file = os.path.join(job_path, 'status.json')
                    if os.path.exists(status_file):
                        try:
                            with open(status_file, 'r') as f:
                                status_data = json.load(f)
                                local_filename = status_data.get('filename')
                                local_status = status_data.get('status')
                        except Exception as e:
                            print(f"Error reading status.json for {job_id}: {e}")

                try:
                    status_response = requests.get(f"{GHIDRA_API_BASE}/status/{job_id}", timeout=2)
                    if status_response.ok:
                        status_data = status_response.json()
                        status = status_data.get('status', local_status or 'done')
                        filename = status_data.get('filename', local_filename or job_id)
                    else:
                        status = local_status or 'done'
                        filename = local_filename or job_id
                except:
                    status = local_status or 'done'
                    filename = local_filename or job_id

                jobs.append({
                    "job_id": job_id,
                    "filename": filename,
                    "status": status,
                    "connected_users": len(room_users.get(job_id, []))
                })
        return jobs
    except Exception as e:
        print(f"Error getting available jobs: {e}")
        return []

@app.route('/api/jobs/<job_id>/strings', methods=['GET'])
@token_required
def get_strings(job_id):
   
    try:
        response = requests.get(f"{GHIDRA_API_BASE}/jobs/{job_id}/strings", timeout=5)
        if response.ok:
            return jsonify(response.json())
        
        return jsonify({
            "strings": [
                {"address": 0x400100, "value": "Hello, World!", "type": "ascii", "length": 13},
                {"address": 0x400110, "value": "Error: %s", "type": "ascii", "length": 10},
                {"address": 0x400120, "value": "Loading...", "type": "ascii", "length": 9},
                {"address": 0x400130, "value": "kernel32.dll", "type": "ascii", "length": 12},
                {"address": 0x400140, "value": "user32.dll", "type": "ascii", "length": 11},
                {"address": 0x400150, "value": "MessageBoxA", "type": "ascii", "length": 11},
                {"address": 0x400160, "value": "ExitProcess", "type": "ascii", "length": 12},
                {"address": 0x400170, "value": "CreateFileA", "type": "ascii", "length": 11},
                {"address": 0x400180, "value": "ReadFile", "type": "ascii", "length": 8},
                {"address": 0x400190, "value": "WriteFile", "type": "ascii", "length": 9},
                {"address": 0x4001a0, "value": "CloseHandle", "type": "ascii", "length": 10},
                {"address": 0x4001b0, "value": "VirtualAlloc", "type": "ascii", "length": 11},
                {"address": 0x4001c0, "value": "VirtualFree", "type": "ascii", "length": 11},
                {"address": 0x4001d0, "value": "GetProcAddress", "type": "ascii", "length": 14},
                {"address": 0x4001e0, "value": "LoadLibraryA", "type": "ascii", "length": 12}
            ]
        })
    except Exception as e:
        log.error(f"Error in get_strings: {e}", exc_info=True)
        return jsonify({"error": "Failed to retrieve strings"}), 500

@app.route('/api/jobs/<job_id>/imports', methods=['GET'])
@token_required
def get_imports(job_id):
  
    try:
        response = requests.get(f"{GHIDRA_API_BASE}/results/{job_id}/imports", timeout=5)
        if response.ok:
            return jsonify(response.json())
        
        return jsonify({
            "imports": [
                {"name": "MessageBoxA", "library": "user32.dll", "address": 0x400200},
                {"name": "ExitProcess", "library": "kernel32.dll", "address": 0x400210},
                {"name": "CreateFileA", "library": "kernel32.dll", "address": 0x400220},
                {"name": "ReadFile", "library": "kernel32.dll", "address": 0x400230},
                {"name": "WriteFile", "library": "kernel32.dll", "address": 0x400240},
                {"name": "CloseHandle", "library": "kernel32.dll", "address": 0x400250},
                {"name": "VirtualAlloc", "library": "kernel32.dll", "address": 0x400260},
                {"name": "VirtualFree", "library": "kernel32.dll", "address": 0x400270},
                {"name": "GetProcAddress", "library": "kernel32.dll", "address": 0x400280},
                {"name": "LoadLibraryA", "library": "kernel32.dll", "address": 0x400290}
            ],
            "exports": [
                {"name": "main", "address": 0x400500},
                {"name": "init", "address": 0x400510},
                {"name": "cleanup", "address": 0x400520},
                {"name": "process_data", "address": 0x400530},
                {"name": "handle_error", "address": 0x400540}
            ],
            "libraries": ["kernel32.dll", "user32.dll"]
        })
    except Exception as e:
        log.error(f"Error in get_imports: {e}", exc_info=True)
        return jsonify({"error": "Failed to retrieve imports"}), 500

@app.route('/api/settings', methods=['POST'])
@admin_required
def save_settings():
    try:
        data = request.get_json() or {}
        r2_path = data.get('r2_path')
        ghidra_url = data.get('ghidra_url')

        from urllib.parse import urlparse
        from radare2_bridge import is_safe_r2_executable

        console.print(f"[cyan][OK]Saving settings - r2_path: {r2_path}, ghidra_url: {ghidra_url}[/cyan]")

        global GHIDRA_API_BASE
        if ghidra_url:
            parsed = urlparse(ghidra_url)
            if parsed.scheme not in ('http', 'https') or not parsed.netloc:
                return jsonify({"success": False, "error": "Invalid Ghidra URL format"}), 400
            GHIDRA_API_BASE = ghidra_url
            console.print(f"[green][OK]Updated GHIDRA_API_BASE to: {GHIDRA_API_BASE}[/green]")
        
        global r2_bridge, r2_agent
        if r2_path:
            norm_path = os.path.abspath(r2_path)
            if not is_safe_r2_executable(norm_path) or not os.path.isfile(norm_path):
                return jsonify({"success": False, "error": "Invalid radare2 binary path or executable file not found"}), 400
            console.print(f"[cyan][OK]Reinitializing radare2 bridge with custom path: {norm_path}[/cyan]")
            r2_bridge = Radare2Bridge(norm_path)
        else:
            console.print("[cyan][OK]Reinitializing radare2 bridge with auto-detection[/cyan]")
            r2_bridge = Radare2Bridge()
        r2_agent = Radare2AgentController(r2_bridge)
        
        console.print("[green][OK]Settings saved successfully[/green]")
        return jsonify({"success": True})
    except Exception as e:
        import traceback
        console.print(f"[red]Error saving settings: {e}[/red]")
        console.print(f"[red]Traceback: {traceback.format_exc()}[/red]")
        return jsonify({"success": False, "error": f"Failed to save settings: {str(e)}"}), 500

@app.route('/api/models', methods=['GET'])
@token_required
def get_models():
   
    try:
        return jsonify({
            "current_model": model_manager.get_current_model(),
            "system_status": model_manager.get_system_status()
        })
    except Exception as e:
        log.error(f"Error in get_models: {e}", exc_info=True)
        return jsonify({"error": "Failed to retrieve models"}), 500

@app.route('/api/models/current', methods=['GET'])
@token_required
def get_current_model():
    
    try:
        return jsonify({
            "model": model_manager.get_current_model(),
            "info": model_manager.get_model_info()
        })
    except Exception as e:
        log.error(f"Error in get_current_model: {e}", exc_info=True)
        return jsonify({"error": "Failed to retrieve current model"}), 500

@app.route('/api/models/switch', methods=['POST'])
@token_required
def switch_model():
  
    try:
        data = request.get_json()
        model_name = data.get('model_name')
        
        if not model_name:
            return jsonify({"error": "model_name is required"}), 400
        
        success = model_manager.set_model(model_name)
        
        if success:
            return jsonify({
                "success": True,
                "current_model": model_manager.get_current_model()
            })
        else:
            return jsonify({"error": "Failed to switch model"}), 400
    except Exception as e:
        log.error(f"Error in switch_model: {e}", exc_info=True)
        return jsonify({"error": "Failed to switch model"}), 500

@app.route('/api/models/test', methods=['POST'])
@token_required
def test_model():
    
    try:
        result = model_manager.test_model_connection()
        return jsonify(result)
    except Exception as e:
        log.error(f"Error in test_model: {e}", exc_info=True)
        return jsonify({"error": "Failed to test model"}), 500

@app.route('/api/models/config', methods=['POST'])
@token_required
def update_model_config():
   
    try:
        data = request.get_json()
        api_base = data.get('api_base')
        api_key = data.get('api_key')
        
        success = model_manager.update_api_config(api_base, api_key)
        
        if success:
            return jsonify({
                "success": True,
                "message": "Model configuration updated",
                "api_base": model_manager.current_config.get("api_base"),
                "api_key": model_manager.current_config.get("api_key")
            })
        else:
            return jsonify({"error": "Failed to update model configuration"}), 400
    except Exception as e:
        log.error(f"Error in update_model_config: {e}", exc_info=True)
        return jsonify({"error": "Failed to update model configuration"}), 500

@app.route('/api/graph/<job_id>', methods=['GET'])
@token_required
def get_graph_data(job_id):
  
    try:
        
        response = requests.get(f"{GHIDRA_API_BASE}/graph/{job_id}", timeout=5)
        
        if response.ok:
            return jsonify(response.json())
        else:
          
            mock_data = {
                "nodes": [
                    {"data": {"id": "n1", "label": "main", "complexity": 80, "critical": True, "size": 50}},
                    {"data": {"id": "n2", "label": "init", "complexity": 40, "critical": False, "size": 30}},
                    {"data": {"id": "n3", "label": "process", "complexity": 60, "critical": True, "size": 40}},
                    {"data": {"id": "n4", "label": "cleanup", "complexity": 20, "critical": False, "size": 25}},
                    {"data": {"id": "n5", "label": "validate", "complexity": 30, "critical": False, "size": 28}}
                ],
                "edges": [
                    {"data": {"source": "n1", "target": "n2", "critical": True}},
                    {"data": {"source": "n1", "target": "n3", "critical": True}},
                    {"data": {"source": "n3", "target": "n4", "critical": False}},
                    {"data": {"source": "n3", "target": "n5", "critical": False}}
                ]
            }
            return jsonify(mock_data)
    except Exception as e:
        log.error(f"Error in get_graph_data: {e}", exc_info=True)
        return jsonify({"error": "Failed to retrieve graph data"}), 500

@app.route('/api/r2/test', methods=['POST'])
@token_required
def test_r2_path():
   
    try:
        data = request.get_json()
        print(f"Request data: {data}")
        r2_path = data.get('r2_path')
        
        if not r2_path:
            print("Error: Path is empty or not provided")
            return jsonify({"error": "Path required"}), 400
        
        print(f"Testing radare2 path: {r2_path}")
        
        test_bridge = Radare2Bridge(r2_path)
        available = test_bridge.check_r2_available()
        version = test_bridge.get_version()
        
        print(f"Radare2 available: {available}, version: {version}")
        
        return jsonify({
            "available": available,
            "path": r2_path,
            "version": version
        })
    except Exception as e:
        log.error(f"Error testing radare2 path: {e}", exc_info=True)
        return jsonify({
            "available": False,
            "error": "Failed to test radare2 path"
        })


@socketio.on('ping')
def handle_ping():
    emit('pong')

@socketio.on('leave_room')
def handle_leave_room(data):
    room = data.get('room', 'default')

    emit('left_room', {'room': room})

@socketio.on('job_status_request')
def handle_job_status_request(data):
    job_id = data.get('job_id')
    if job_id:
        try:
            response = requests.get(f"{GHIDRA_API_BASE}/status/{job_id}")
            if response.ok:
                status_data = response.json()
                emit('job_status_update', status_data)
        except Exception as e:
            log.error(f"Error in handle_job_status_request: {e}", exc_info=True)
            emit('error', {'message': 'Failed to get job status'})

@socketio.on('heartbeat')
def handle_heartbeat(sid):
    emit('heartbeat_response', {'timestamp': datetime.datetime.now().isoformat()})

@app.route('/api/active-re/jobs', methods=['GET'])
@token_required
def active_re_jobs():
    """List local analysis jobs that are ready for Active Reverse Engineering.

    This endpoint connects Local Analysis Jobs with Active RE by providing
    a list of jobs with their binary paths already resolved.
    """
    try:
        jobs_dir = os.path.join(os.path.dirname(os.path.dirname(__file__)), 'data')

        if not os.path.exists(jobs_dir):
            return jsonify({"jobs": [], "count": 0})

        job_directories = [d for d in os.listdir(jobs_dir) if os.path.isdir(os.path.join(jobs_dir, d))]

        active_re_jobs = []
        for job_id in job_directories:
            job_info = get_local_job_info(job_id)
            if job_info.get('found'):
                active_re_jobs.append({
                    "job_id": job_id,
                    "filename": job_info['filename'],
                    "file_size": job_info['file_size'],
                    "status": job_info['status'],
                    "has_memory_layout": job_info['has_memory_layout'],
                    "ready_for_active_re": job_info['status'] == 'ready_for_active_re'
                })

      
        active_re_jobs.sort(key=lambda x: (not x['ready_for_active_re'], x['filename']))

        return jsonify({
            "jobs": active_re_jobs,
            "count": len(active_re_jobs),
            "ready_count": sum(1 for j in active_re_jobs if j['ready_for_active_re'])
        })

    except Exception as e:
        log.error(f"Error in active_re_jobs: {e}", exc_info=True)
        return jsonify({"error": "Failed to retrieve jobs", "details": str(e)}), 500


@app.route('/api/active-re/jobs/<job_id>', methods=['GET'])
@token_required
def active_re_job_detail(job_id):
    """Get detailed information about a specific job for Active RE.

    Includes resolved binary_path and all metadata needed for Active RE execution.
    """
    try:
        job_info = get_local_job_info(job_id)

        if not job_info.get('found'):
            return jsonify({"error": job_info.get('error', 'Job not found')}), 404

     
        response = {
            "job_id": job_id,
            "binary_path": job_info['binary_path'],
            "filename": job_info['filename'],
            "file_size": job_info['file_size'],
            "status": job_info['status'],
            "has_artifacts": job_info['has_artifacts'],
            "has_memory_layout": job_info['has_memory_layout'],
            "ready_for_active_re": job_info['status'] == 'ready_for_active_re',
            "message": "Job ready for Active RE" if job_info['status'] == 'ready_for_active_re' else "Job needs analysis first"
        }

        return jsonify(response)

    except Exception as e:
        log.error(f"Error in active_re_job_detail: {e}", exc_info=True)
        return jsonify({"error": "Failed to retrieve job details", "details": str(e)}), 500


@app.route('/api/active-re/plan', methods=['POST'])
@token_required
def active_re_plan():
    try:
        data = request.get_json()
        job_id = data.get('job_id')
        binary_path = data.get('binary_path')
        analysis_goal = data.get('analysis_goal')
        binary_type = data.get('binary_type')

        if job_id:

            job_info = get_local_job_info(job_id)
            if not job_info.get('found'):
                return jsonify({"error": job_info.get('error', 'Job not found')}), 404
            binary_path = job_info['binary_path']
            log.info(f"[Active RE Plan] Resolved job {job_id} to binary: {binary_path}")
        elif not binary_path:
            return jsonify({"error": "Either job_id or binary_path is required"}), 400

        if not analysis_goal:
            return jsonify({"error": "analysis_goal is required"}), 400

        active_re_agent = get_active_re_agent()
        plan = active_re_agent.plan_execution_strategy(binary_path, analysis_goal)

       
        if job_id:
            plan['job_id'] = job_id
            plan['resolved_from_job'] = True

        return jsonify(plan)
    except Exception as e:
        log.error(f"Error in active_re_plan: {e}", exc_info=True)
        return jsonify({"error": "Failed to plan active RE execution"}), 500

@app.route('/api/active-re/execute', methods=['POST'])
@token_required
def active_re_execute():
    try:
        data = request.get_json()
        job_id = data.get('job_id')
        binary_path = data.get('binary_path')
        script_content = data.get('script_content')

     
        if job_id:
         
            job_info = get_local_job_info(job_id)
            if not job_info.get('found'):
                return jsonify({"error": job_info.get('error', 'Job not found')}), 404
            binary_path = job_info['binary_path']
            log.info(f"[Active RE Execute] Resolved job {job_id} to binary: {binary_path}")
        elif not binary_path:
            return jsonify({"error": "Either job_id or binary_path is required"}), 400

        active_re_agent = get_active_re_agent()
        result = active_re_agent.execute_with_frida(binary_path, script_content)

     
        if job_id:
            result['job_id'] = job_id
            result['resolved_from_job'] = True

        return jsonify(result)
    except Exception as e:
        log.error(f"Error in active_re_execute: {e}", exc_info=True)
        return jsonify({"error": "Failed to execute active RE"}), 500

@app.route('/api/active-re/monitor', methods=['POST'])
@token_required
def active_re_monitor():
    try:
        data = request.get_json()
        job_id = data.get('job_id')
        duration = data.get('duration', 30)

        if not job_id:
            return jsonify({"error": "job_id is required"}), 400

        active_re_agent = get_active_re_agent()
        result = active_re_agent.monitor_execution(job_id, duration)

        return jsonify(result)
    except Exception as e:
        log.error(f"Error in active_re_monitor: {e}", exc_info=True)
        return jsonify({"error": "Failed to monitor active RE"}), 500

@app.route('/api/active-re/chat', methods=['POST'])
@token_required
def active_re_chat():
    try:
        data = request.get_json()
        message = data.get('message')

        if not message:
            return jsonify({"error": "message is required"}), 400

        active_re_agent = get_active_re_agent()
        response = active_re_agent.chat_completion_stream(message)

        return jsonify({"response": response})
    except Exception as e:
        log.error(f"Error in active_re_chat: {e}", exc_info=True)
        return jsonify({"error": "Failed to complete active RE chat"}), 500

@app.route('/api/active-re/ai-suggest-goals', methods=['POST'])
@token_required
def active_re_ai_suggest_goals():
    try:
        data = request.get_json()
        job_id = data.get('job_id')
        binary_path = data.get('binary_path')

        if not job_id or not binary_path:
            return jsonify({"error": "job_id and binary_path are required"}), 400

 
        active_re_agent = get_active_re_agent()
        if not active_re_agent.llm_client:
       
            suggestions = [
                "Find security vulnerabilities in the binary",
                "Analyze the behavior and functionality",
                "Extract and understand the control flow",
                "Identify suspicious API calls and functions"
            ]
            return jsonify({"suggestions": suggestions})

      
        prompt = f"""
        Binary: {binary_path}
        Job ID: {job_id}
        
        Suggest 3-4 specific analysis goals for this binary that would be useful for reverse engineering.
        Focus on security analysis, behavior understanding, and vulnerability detection.
        """
        
        response = active_re_agent.llm_client.completion(
            messages=[{"role": "user", "content": prompt}]
        )
        
     
        suggestions = response.strip().split('\n') if response else []
        
        return jsonify({"suggestions": suggestions})
    except Exception as e:
        log.error(f"Error in active_re_ai_suggest_goals: {e}", exc_info=True)
       
        suggestions = [
            "Find security vulnerabilities in the binary",
            "Analyze the behavior and functionality"
        ]
        return jsonify({"suggestions": suggestions})

@app.route('/api/active-re/ai-generate-frida-script', methods=['POST'])
@token_required
def active_re_ai_generate_frida_script():
    try:
        data = request.get_json()
        job_id = data.get('job_id')
        binary_path = data.get('binary_path')
        analysis_goal = data.get('analysis_goal', 'General analysis')

        if not job_id or not binary_path:
            return jsonify({"error": "job_id and binary_path are required"}), 400

        active_re_agent = get_active_re_agent()
        if not active_re_agent.llm_client:
       
            from core.frida_instrumentation import FridaScriptTemplates
            script = FridaScriptTemplates.api_call_tracing()
            return jsonify({"script": script})

       
        prompt = f"""
        Binary: {binary_path}
        Analysis Goal: {analysis_goal}
        
        Generate a Frida JavaScript script for dynamic analysis of this binary.
        The script should:
        1. Hook relevant API calls based on the analysis goal
        2. Monitor function calls and parameters
        3. Log important events
        4. Be safe and not crash the target application
        
        Return only the JavaScript code without any explanations.
        """
        
        response = active_re_agent.llm_client.completion(
            messages=[{"role": "user", "content": prompt}]
        )
        
        script = response.strip() if response else ""
        
        return jsonify({"script": script})
    except Exception as e:
        log.error(f"Error in active_re_ai_generate_frida_script: {e}", exc_info=True)
       
        from core.frida_instrumentation import FridaScriptTemplates
        script = FridaScriptTemplates.api_call_tracing()
        return jsonify({"script": script})

@app.route('/api/active-re/ai-suggest-analysis', methods=['POST'])
@token_required
def active_re_ai_suggest_analysis():
    try:
        data = request.get_json()
        job_id = data.get('job_id')
        binary_path = data.get('binary_path')

        if not job_id or not binary_path:
            return jsonify({"error": "job_id and binary_path are required"}), 400

        active_re_agent = get_active_re_agent()
        if not active_re_agent.llm_client:
            suggestions = [
                "Perform comprehensive security analysis using all available tools",
                "Analyze control flow and identify suspicious functions",
                "Monitor network and file system activity during execution"
            ]
            return jsonify({"suggestions": suggestions})

        prompt = f"""
        Binary: {binary_path}
        Job ID: {job_id}
        
        Suggest 3-4 comprehensive analysis requests for the orchestrator.
        Each request should describe what type of analysis to perform and what tools to use.
        """
        
        response = active_re_agent.llm_client.completion(
            messages=[{"role": "user", "content": prompt}]
        )
        
        suggestions = response.strip().split('\n') if response else []
        
        return jsonify({"suggestions": suggestions})
    except Exception as e:
        log.error(f"Error in active_re_ai_suggest_analysis: {e}", exc_info=True)
        suggestions = [
            "Perform comprehensive security analysis using all available tools"
        ]
        return jsonify({"suggestions": suggestions})
        return jsonify({"error": "Failed to complete active RE chat"}), 500

@app.route('/api/orchestrator/plan', methods=['POST'])
@token_required
def orchestrator_plan():
    try:
        data = request.get_json()
        binary_path = data.get('binary_path')
        user_request = data.get('user_request')
        binary_type = data.get('binary_type')

        if not binary_path or not user_request:
            return jsonify({"error": "binary_path and user_request are required"}), 400

        orchestrator = get_orchestrator_agent()
        strategy = orchestrator.decide_analysis_strategy(binary_path, user_request, binary_type)

        return jsonify(strategy)
    except Exception as e:
        log.error(f"Error in orchestrator_plan: {e}", exc_info=True)
        return jsonify({"error": "Failed to plan orchestrator execution"}), 500

@app.route('/api/orchestrator/execute', methods=['POST'])
@token_required
def orchestrator_execute():
    try:
        data = request.get_json()
        job_id = data.get('job_id')
        binary_path = data.get('binary_path')
        strategy = data.get('strategy')

        if not job_id or not binary_path or not strategy:
            return jsonify({"error": "job_id, binary_path, and strategy are required"}), 400

        orchestrator = get_orchestrator_agent()
        result = orchestrator.execute_analysis(job_id, binary_path, strategy)

        return jsonify(result)
    except Exception as e:
        log.error(f"Error in orchestrator_execute: {e}", exc_info=True)
        return jsonify({"error": "Failed to execute orchestrator analysis"}), 500

@app.route('/api/orchestrator/approvals', methods=['GET'])
@token_required
def orchestrator_approvals():
    try:
        orchestrator = get_orchestrator_agent()
        approvals = orchestrator.get_pending_approvals()

        return jsonify({"approvals": approvals})
    except Exception as e:
        log.error(f"Error in orchestrator_approvals: {e}", exc_info=True)
        return jsonify({"error": "Failed to retrieve orchestrator approvals"}), 500

@app.route('/api/orchestrator/approve', methods=['POST'])
@token_required
def orchestrator_approve():
    try:
        data = request.get_json()
        job_id = data.get('job_id')
        approved = data.get('approved', True)

        if not job_id:
            return jsonify({"error": "job_id is required"}), 400

        orchestrator = get_orchestrator_agent()
        result = orchestrator.approve_operation(job_id, approved)

        return jsonify({"success": result})
    except Exception as e:
        log.error(f"Error in orchestrator_approve: {e}", exc_info=True)
        return jsonify({"error": "Failed to approve orchestrator operation"}), 500

@app.route('/api/orchestrator/tasks', methods=['GET'])
@token_required
def orchestrator_tasks():
    try:
        orchestrator = get_orchestrator_agent()
        tasks = orchestrator.get_all_tasks()

        return jsonify(tasks)
    except Exception as e:
        log.error(f"Error in get_graph_data: {e}", exc_info=True)
        return jsonify({"error": "Failed to retrieve graph data"}), 500

@app.route('/api/orchestrator/tasks/<job_id>', methods=['GET'])
@token_required
def orchestrator_task_status(job_id):
    try:
        orchestrator = get_orchestrator_agent()
        task = orchestrator.get_task_status(job_id)

        if not task:
            return jsonify({"error": "Task not found"}), 404

        return jsonify(task)
    except Exception as e:
        log.error(f"Error in orchestrator_task_status: {e}", exc_info=True)
        return jsonify({"error": "Failed to retrieve task status"}), 500

@app.route('/api/report/generate', methods=['POST'])
@token_required
def report_generate():
    try:
        data = request.get_json()
        job_id = data.get('job_id')
        analysis_results = data.get('analysis_results')
        output_format = data.get('output_format', 'json')

        if not job_id or not analysis_results:
            return jsonify({"error": "job_id and analysis_results are required"}), 400

        report_agent = get_report_agent()
        report = report_agent.generate_comprehensive_report(job_id, analysis_results, output_format)

        return jsonify(report)
    except Exception as e:
        log.error(f"Error in report_generate: {e}", exc_info=True)
        return jsonify({"error": "Failed to generate report"}), 500

@app.route('/api/rag/search', methods=['POST'])
@token_required
def rag_search():
    try:
        data = request.get_json()
        query = data.get('query')
        collections = data.get('collections')
        n_results = data.get('n_results')

        if not query:
            return jsonify({"error": "query is required"}), 400

        sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
        from core.retriever import get_retriever

        retriever = get_retriever()
        results = retriever.retrieve_context(query, collections, n_results)

        return jsonify(results)
    except Exception as e:
        log.error(f"Error in rag_search: {e}", exc_info=True)
        return jsonify({"error": "Failed to perform RAG search"}), 500

@app.route('/api/rag/similar-functions', methods=['POST'])
@token_required
def rag_similar_functions():
    try:
        data = request.get_json()
        function_code = data.get('function_code')
        n_results = data.get('n_results')

        if not function_code:
            return jsonify({"error": "function_code is required"}), 400

        sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
        from core.retriever import get_retriever

        retriever = get_retriever()
        results = retriever.retrieve_similar_functions(function_code, n_results)

        return jsonify({"results": results})
    except Exception as e:
        log.error(f"Error in rag_similar_functions: {e}", exc_info=True)
        return jsonify({"error": "Failed to retrieve similar functions"}), 500

@app.route('/api/rag/vulnerabilities', methods=['POST'])
@token_required
def rag_vulnerabilities():
    try:
        data = request.get_json()
        code_snippet = data.get('code_snippet')
        n_results = data.get('n_results')

        if not code_snippet:
            return jsonify({"error": "code_snippet is required"}), 400

        sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
        from core.retriever import get_retriever

        retriever = get_retriever()
        results = retriever.retrieve_vulnerability_patterns(code_snippet, n_results)

        return jsonify({"results": results})
    except Exception as e:
        log.error(f"Error in rag_vulnerabilities: {e}", exc_info=True)
        return jsonify({"error": "Failed to retrieve vulnerability patterns"}), 500

def signal_handler(sig, frame):

    print("\n\nReceived interrupt signal. Force closing all connections...")
    try:

        for sid in list(connected_clients.keys()):
            try:
                socketio.disconnect(sid)
            except:
                pass


        for room_id in list(room_users.keys()):
            try:
                socketio.close_room(room_id)
            except:
                pass

        console.print("[yellow]All connections force closed. Exiting...[/yellow]")
    except Exception as e:
        console.print(f"[red]Error during force shutdown: {e}[/red]")
    finally:
        sys.exit(0)

if __name__ == '__main__':
    try:
        console.print("[cyan]Starting server...[/cyan]")
        

       
        signal.signal(signal.SIGINT, signal_handler)
        
        with app.app_context():
            try:
                db.create_all()
            except Exception as e:
                console.print(f"[yellow][WARNING] Failed to create database tables: {e}[/yellow]")
                console.print("[yellow][WARNING] Continuing without database initialization...[/yellow]")
        
        socketio.run(app, debug=False, port=5000, allow_unsafe_werkzeug=True)
    except KeyboardInterrupt:
        console.print("\n\n[yellow][OK] Server shutdown requested by user[/yellow]")
        signal_handler(signal.SIGINT, None)
    except (OSError, PermissionError) as e:
        console.print(f"\n\n[red][ERROR] System error: {e}[/red]")
        console.print("[yellow][WARNING] Please check file permissions and try again[/yellow]")
        sys.exit(1)
    except ImportError as e:
        console.print(f"\n\n[red][ERROR] Import error: {e}[/red]")
        console.print("[yellow][WARNING] Please check that all required dependencies are installed[/yellow]")
        sys.exit(1)
    except Exception as e:
        console.print(f"\n\n[red][ERROR] Unexpected error during startup: {e}[/red]")
        import traceback
        traceback.print_exc()
        sys.exit(1)
