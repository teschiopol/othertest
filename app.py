import os
from flask import Flask, request, jsonify, g
from flask_jwt_extended import (
    JWTManager, create_access_token, jwt_required, get_jwt_identity
)
import psycopg2
import redis
from datetime import timedelta
from middleware import sanitization_hook, admin_required
from pii_service import pii_service
from rate_limit_service import rate_limit_service
from audit_service import audit_service

app = Flask(__name__)

# Configuration
app.config['JWT_SECRET_KEY'] = os.environ.get('JWT_SECRET_KEY', 'e288Vddcf2QR5hxrwdvehzQ3CA6n0lG1S1VxLUIhscU')
app.config['JWT_ACCESS_TOKEN_EXPIRES'] = timedelta(hours=24)

jwt = JWTManager(app)

# Database connection
def get_db_connection():
    conn = psycopg2.connect(os.environ.get('DATABASE_URL'))
    return conn

def get_user_by_id(user_id: int):
    """Fetch user from database."""
    conn = get_db_connection()
    cursor = conn.cursor()
    
    try:
        cursor.execute("""
            SELECT id, username, email, role, department 
            FROM users 
            WHERE id = %s
        """, (user_id,))
        
        row = cursor.fetchone()
        if row:
            return {
                'id': row[0],
                'username': row[1],
                'email': row[2],
                'role': row[3],
                'department': row[4]
            }
        return None
    finally:
        cursor.close()
        conn.close()

def get_user_by_username(username: str):
    """Fetch user by username."""
    conn = get_db_connection()
    cursor = conn.cursor()
    
    try:
        cursor.execute("""
            SELECT id, username, email, password_hash, role, department 
            FROM users 
            WHERE username = %s
        """, (username,))
        
        row = cursor.fetchone()
        if row:
            return {
                'id': row[0],
                'username': row[1],
                'email': row[2],
                'password_hash': row[3],
                'role': row[4],
                'department': row[5]
            }
        return None
    finally:
        cursor.close()
        conn.close()

@app.before_request
@jwt_required(optional=True)
def load_user():
    """Load user into context before each request."""
    try:
        user_id = get_jwt_identity()
        if user_id:
            g.current_user = get_user_by_id(user_id)
    except:
        g.current_user = None

# Redis connection
redis_client = redis.from_url(os.environ.get('REDIS_URL'))

@app.route('/')
def index():
    return jsonify({"message": "Flask app running!"})

@app.route('/health')
def health():
    try:
        # Test Postgres
        conn = get_db_connection()
        conn.close()
        postgres_status = "connected"
    except Exception as e:
        postgres_status = f"error: {str(e)}"
    
    try:
        # Test Redis
        redis_client.ping()
        redis_status = "connected"
    except Exception as e:
        redis_status = f"error: {str(e)}"
    
    return jsonify({
        "postgres": postgres_status,
        "redis": redis_status
    })

@app.route('/api/auth/login', methods=['POST'])
def login():
    """
    Login endpoint to get JWT token.
    """
    data = request.get_json()
    username = data.get('username')
    password = data.get('password')
    
    if not username or not password:
        return jsonify({'error': 'Username and password required'}), 400
    
    user = get_user_by_username(username)
    
    if not user:
        return jsonify({'error': 'Invalid credentials'}), 401
    
    # Create access token
    access_token = create_access_token(identity=str(user['id']))
    
    return jsonify({
        'access_token': access_token,
        'user': {
            'id': user['id'],
            'username': user['username'],
            'role': user['role'],
            'department': user['department']
        }
    }), 200

@app.route('/api/ai/chat', methods=['POST'])
@jwt_required()
@sanitization_hook
def ai_chat():
    """
    Main AI chat endpoint with PII redaction and rate limiting.
    """
    data = request.get_json()
    message = data.get('message', '')
    
    # Simulate AI response
    ai_response = {
        'response': f"I received your message: {message}. Your contact is john.doe@example.com and your SSN is 123-45-6789. Call me at +1-555-123-4567.",
        'metadata': {
            'model': 'gpt-4',
            'tokens': 150
        }
    }
    
    return ai_response, 200

@app.route('/api/ai/analyze', methods=['POST'])
@jwt_required()
@sanitization_hook
def ai_analyze():
    """
    AI analysis endpoint for document analysis.
    """
    data = request.get_json()
    text = data.get('text', '')
    
    # Simulate AI analysis
    analysis_result = {
        'summary': f"Analysis of document containing: {text}",
        'entities_found': [
            'John Doe (john.doe@company.com)',
            'SSN: 987-65-4321',
            'Phone: +1-555-987-6543'
        ],
        'sentiment': 'neutral'
    }
    
    return analysis_result, 200

@app.route('/api/user/profile', methods=['GET'])
@jwt_required()
def get_profile():
    """Get current user profile."""
    user = g.current_user
    
    if not user:
        return jsonify({'error': 'User not found'}), 404
    
    # Get usage stats
    stats = audit_service.get_user_stats(user['id'])
    usage = rate_limit_service.get_usage_stats(user['id'], user['role'])
    
    return jsonify({
        'user': user,
        'stats': stats,
        'rate_limit': usage
    }), 200

@app.route('/api/user/usage', methods=['GET'])
@jwt_required()
def get_usage():
    """Get user usage statistics."""
    user = g.current_user
    
    if not user:
        return jsonify({'error': 'User not found'}), 404
    
    usage = rate_limit_service.get_usage_stats(user['id'], user['role'])
    stats = audit_service.get_user_stats(user['id'])
    
    return jsonify({
        'rate_limit': usage,
        'audit_stats': stats
    }), 200

@app.route('/api/admin/logs', methods=['GET'])
@jwt_required()
@admin_required
def get_audit_logs():
    """
    Get audit logs with filters (Admin only).
    
    GET /api/admin/logs?limit=50&department=Finance&pii_detected=true
    """
    limit = request.args.get('limit', 100, type=int)
    offset = request.args.get('offset', 0, type=int)
    user_id = request.args.get('user_id', type=int)
    department = request.args.get('department')
    pii_detected = request.args.get('pii_detected', type=lambda v: v.lower() == 'true')
    
    logs = audit_service.get_logs(
        limit=limit,
        offset=offset,
        user_id=user_id,
        department=department,
        pii_detected=pii_detected
    )
    
    # Convert datetime objects to strings for JSON serialization
    for log in logs:
        if 'created_at' in log and log['created_at']:
            log['created_at'] = log['created_at'].isoformat()
    
    return jsonify({
        'logs': logs,
        'total': len(logs),
        'limit': limit,
        'offset': offset
    }), 200

@app.route('/api/admin/stats/departments', methods=['GET'])
@jwt_required()
@admin_required
def get_department_stats():
    """
    Get usage statistics by department (Admin only).
    """
    stats = audit_service.get_department_stats()
    
    return jsonify({
        'departments': stats
    }), 200

@app.route('/api/admin/stats/pii-trends', methods=['GET'])
@jwt_required()
@admin_required
def get_pii_trends():
    """
    Get PII detection trends over time (Admin only).
    
    GET /api/admin/stats/pii-trends?days=7
    """
    days = request.args.get('days', 7, type=int)
    trends = audit_service.get_pii_trends(days)
    
    return jsonify({
        'trends': trends,
        'period_days': days
    }), 200

@app.route('/api/admin/users', methods=['GET'])
@jwt_required()
@admin_required
def get_all_users():
    """Get all users (Admin only)."""
    conn = get_db_connection()
    cursor = conn.cursor()
    
    try:
        cursor.execute("""
            SELECT id, username, email, role, department, created_at 
            FROM users 
            ORDER BY created_at DESC
        """)
        
        columns = [desc[0] for desc in cursor.description]
        users = []
        
        for row in cursor.fetchall():
            user_dict = dict(zip(columns, row))
            # Get stats for each user
            user_dict['stats'] = audit_service.get_user_stats(user_dict['id'])
            users.append(user_dict)
        
        return jsonify({'users': users}), 200
        
    finally:
        cursor.close()
        conn.close()

@app.route('/api/admin/rate-limit/reset/<int:user_id>', methods=['POST'])
@jwt_required()
@admin_required
def reset_rate_limit(user_id: int):
    """
    Reset rate limit for a user (Admin only).
    
    POST /api/admin/rate-limit/reset/123
    """
    success = rate_limit_service.reset_user_limit(user_id)
    
    if success:
        return jsonify({'message': 'Rate limit reset successfully'}), 200
    else:
        return jsonify({'error': 'Failed to reset rate limit'}), 500

@app.route('/api/test/pii-detection', methods=['POST'])
@jwt_required()
def test_pii_detection():
    """
    Test PII detection without saving to audit log.
    """
    data = request.get_json()
    text = data.get('text', '')
    
    # Detect PII
    pii_detected = pii_service.detect_pii(text)
    
    # Redact PII
    redacted_text, pii_types, count = pii_service.redact_pii(text, should_redact=True)
    
    return jsonify({
        'original_text': text,
        'redacted_text': redacted_text,
        'pii_detected': pii_detected,
        'pii_types': pii_types,
        'redaction_count': count
    }), 200

@app.errorhandler(404)
def not_found(error):
    return jsonify({'error': 'Endpoint not found'}), 404

@app.errorhandler(500)
def internal_error(error):
    return jsonify({'error': 'Internal server error'}), 500

if __name__ == '__main__':
    app.run(host='0.0.0.0', debug=True)
