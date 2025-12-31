from functools import wraps
from flask import request, jsonify, g
from typing import Callable
import json
from pii_service import pii_service
from audit_service import audit_service
from rate_limit_service import rate_limit_service

class SecurityMiddleware:
    """
    Centralized middleware for PII redaction, rate limiting, and audit logging.
    """
    
    # Roles that can see unredacted PII
    PRIVILEGED_ROLES = ['admin']
    
    @staticmethod
    def sanitization_hook(f: Callable) -> Callable:
        """
        Decorator that applies security layers to API endpoints:
        1. Rate limiting
        2. Request processing
        3. Response PII redaction
        4. Audit logging
        """
        @wraps(f)
        def decorated_function(*args, **kwargs):
            # Get user from context (set by JWT authentication)
            user = getattr(g, 'current_user', None)
            
            if not user:
                return jsonify({'error': 'Unauthorized'}), 401
            
            user_id = user['id']
            username = user['username']
            role = user['role']
            department = user.get('department')
            
            allowed, current_count, limit = rate_limit_service.check_rate_limit(
                user_id, role
            )
            
            if not allowed:
                # Log rate limit violation
                audit_service.log_rate_limit_violation(
                    user_id=user_id,
                    username=username,
                    role=role,
                    department=department,
                    limit_exceeded=current_count,
                    ip_address=request.remote_addr
                )
                
                return jsonify({
                    'error': 'Rate limit exceeded',
                    'current': current_count,
                    'limit': limit,
                    'reset_in_seconds': rate_limit_service.get_ttl(user_id)
                }), 429
            
            try:
                response = f(*args, **kwargs)
                
                if isinstance(response, tuple):
                    response_data, status_code = response
                else:
                    response_data = response
                    status_code = 200
                
                # Parse response data
                if hasattr(response_data, 'get_json'):
                    original_data = response_data.get_json()
                elif isinstance(response_data, dict):
                    original_data = response_data
                else:
                    original_data = {'response': str(response_data)}
                
            except Exception as e:
                # Log error
                audit_service.log_request(
                    user_id=user_id,
                    username=username,
                    role=role,
                    department=department,
                    endpoint=request.path,
                    request_method=request.method,
                    request_data=request.get_json() or {},
                    response_data={'error': str(e)},
                    pii_detected=False,
                    pii_types=[],
                    redacted_count=0,
                    status_code=500,
                    ip_address=request.remote_addr,
                    user_agent=request.headers.get('User-Agent', '')
                )
                raise
            
            should_redact = role not in SecurityMiddleware.PRIVILEGED_ROLES
            
            redacted_data, pii_types, redaction_count = pii_service.scan_json_response(
                data=original_data,
                should_redact=should_redact
            )
            
            audit_service.log_request(
                user_id=user_id,
                username=username,
                role=role,
                department=department,
                endpoint=request.path,
                request_method=request.method,
                request_data=request.get_json() or {},
                response_data=redacted_data,
                pii_detected=len(pii_types) > 0,
                pii_types=pii_types,
                redacted_count=redaction_count,
                status_code=status_code,
                ip_address=request.remote_addr,
                user_agent=request.headers.get('User-Agent', '')
            )
            
            final_response = jsonify(redacted_data)
            final_response.status_code = status_code
            
            # Add rate limit headers
            remaining, total_limit = rate_limit_service.get_remaining_requests(
                user_id, role
            )
            
            if total_limit is not None:
                final_response.headers['X-RateLimit-Limit'] = str(total_limit)
                final_response.headers['X-RateLimit-Remaining'] = str(remaining)
                final_response.headers['X-RateLimit-Reset'] = str(
                    rate_limit_service.get_ttl(user_id)
                )
            
            # Add PII detection headers
            if len(pii_types) > 0:
                final_response.headers['X-PII-Detected'] = 'true'
                final_response.headers['X-PII-Types'] = ','.join(pii_types)
                if should_redact:
                    final_response.headers['X-PII-Redacted'] = str(redaction_count)
            
            return final_response
        
        return decorated_function
    
    @staticmethod
    def admin_required(f: Callable) -> Callable:
        """Decorator to restrict endpoints to admin users only."""
        @wraps(f)
        def decorated_function(*args, **kwargs):
            user = getattr(g, 'current_user', None)
            
            if not user:
                return jsonify({'error': 'Unauthorized'}), 401
            
            if user['role'] != 'admin':
                return jsonify({'error': 'Admin access required'}), 403
            
            return f(*args, **kwargs)
        
        return decorated_function


# Export decorator instances
sanitization_hook = SecurityMiddleware.sanitization_hook
admin_required = SecurityMiddleware.admin_required
