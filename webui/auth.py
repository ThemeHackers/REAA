import jwt
import hashlib
from datetime import datetime, timedelta, timezone
from functools import wraps
from flask import request, jsonify, current_app, redirect
from models import User, Session

class AuthManager:
    def __init__(self, secret_key=None):
        self.secret_key = secret_key
        self.algorithm = 'HS256'
        self.token_expiry = timedelta(hours=24)

    def set_secret_key(self, secret_key):
        """Set JWT secret key at application startup."""
        self.secret_key = secret_key

    def _token_hash(self, token):
        """Stable token hash for session lookup and revocation."""
        return hashlib.sha256(token.encode('utf-8')).hexdigest()
    
    def generate_token(self, user_id):
        """Generate JWT token for user"""
        if not self.secret_key:
            raise RuntimeError("JWT secret key is not configured")
        now = datetime.now(timezone.utc)
        payload = {
            'user_id': user_id,
            'exp': now + self.token_expiry,
            'iat': now
        }
        return jwt.encode(payload, self.secret_key, algorithm=self.algorithm)
    
    def decode_token(self, token):
        """Decode and validate JWT token"""
        if not self.secret_key or not token:
            return None
        try:
            payload = jwt.decode(token, self.secret_key, algorithms=[self.algorithm])
            return payload
        except (jwt.ExpiredSignatureError, jwt.InvalidTokenError):
            return None
    
    def verify_token(self, token):
        """Validate token signature, session active state, and user active status."""
        payload = self.decode_token(token)
        if payload and 'user_id' in payload:
            session = Session.query.filter_by(
                token_hash=self._token_hash(token),
                is_active=True
            ).first()
            if session:
                exp = session.expires_at
                if exp.tzinfo is None:
                    exp = exp.replace(tzinfo=timezone.utc)
                now = datetime.now(timezone.utc)
                if exp > now:
                    user = User.query.get(payload['user_id'])
                    if user and user.is_active:
                        return payload['user_id']
        return None
    
    def create_session(self, user_id, token):
        """Create session record in database"""
        now = datetime.now(timezone.utc)
        session = Session(
            user_id=user_id,
            token_hash=self._token_hash(token),
            expires_at=now + self.token_expiry
        )
        from models import db
        db.session.add(session)
        db.session.commit()
        return session
    
    def invalidate_session(self, token):
        """Invalidate a session"""
        if not token:
            return False
        session = Session.query.filter_by(token_hash=self._token_hash(token)).first()
        if session:
            session.is_active = False
            from models import db
            db.session.commit()
            return True
        return False

auth_manager = AuthManager()

def token_required(f):
    """Decorator to protect routes with JWT authentication from Header or Secure Cookie"""
    @wraps(f)
    def decorated(*args, **kwargs):
        token = None

        if 'Authorization' in request.headers:
            auth_header = request.headers['Authorization'].strip()
            if auth_header.startswith('Bearer '):
                token = auth_header[7:].strip()
            elif ' ' in auth_header:
                parts = auth_header.split(' ', 1)
                token = parts[1].strip()
            else:
                token = auth_header

        if not token:
            token = request.cookies.get('token') or request.cookies.get('access_token')

        if not token:
            accept_header = request.headers.get('Accept', '')
            if 'text/html' in accept_header:
                return redirect('/login')
            return jsonify({'error': 'Authentication token is missing'}), 401
        
        user_id = auth_manager.verify_token(token)
        if not user_id:
            accept_header = request.headers.get('Accept', '')
            if 'text/html' in accept_header:
                return redirect('/login')
            return jsonify({'error': 'Authentication token is invalid or expired'}), 401
        
        request.current_user_id = user_id
        return f(*args, **kwargs)
    
    return decorated

def admin_required(f):
    """Decorator to protect routes requiring admin role"""
    @wraps(f)
    @token_required
    def decorated(*args, **kwargs):
        user = User.query.get(request.current_user_id)
        if not user or user.role != 'admin':
            return jsonify({'error': 'Admin privilege required'}), 403
        return f(*args, **kwargs)
    
    return decorated
