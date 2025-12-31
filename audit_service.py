import psycopg2
from psycopg2.extras import Json
from datetime import datetime
from typing import Optional, List, Dict
import os
import json

class AuditLogService:
    """
    Service to log all AI interactions for compliance and monitoring.
    """
    
    def __init__(self, database_url: str = None):
        """Initialize database connection."""
        self.database_url = database_url or os.environ.get('DATABASE_URL')
    
    def _get_connection(self):
        """Get database connection."""
        return psycopg2.connect(self.database_url)
    
    def log_request(
        self,
        user_id: int,
        username: str,
        role: str,
        department: Optional[str],
        endpoint: str,
        request_method: str,
        request_data: dict,
        response_data: dict,
        pii_detected: bool,
        pii_types: List[str],
        redacted_count: int,
        status_code: int,
        ip_address: str,
        user_agent: str
    ) -> int:
        """
        Log an AI request with all metadata.
        
        Returns:
            Log entry ID
        """
        conn = self._get_connection()
        cursor = conn.cursor()
        
        try:
            cursor.execute("""
                INSERT INTO audit_logs (
                    user_id, username, role, department, endpoint, request_method,
                    request_data, response_data, pii_detected, pii_types, 
                    redacted_count, status_code, ip_address, user_agent
                ) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
                RETURNING id
            """, (
                user_id, username, role, department, endpoint, request_method,
                json.dumps(request_data), json.dumps(response_data), 
                pii_detected, pii_types, redacted_count, status_code, 
                ip_address, user_agent
            ))
            
            log_id = cursor.fetchone()[0]
            conn.commit()
            return log_id
            
        except Exception as e:
            conn.rollback()
            print(f"Error logging audit entry: {e}")
            raise
        finally:
            cursor.close()
            conn.close()
    
    def log_rate_limit_violation(
        self,
        user_id: int,
        username: str,
        role: str,
        department: Optional[str],
        limit_exceeded: int,
        ip_address: str
    ):
        """Log a rate limit violation."""
        conn = self._get_connection()
        cursor = conn.cursor()
        
        try:
            cursor.execute("""
                INSERT INTO rate_limit_violations (
                    user_id, username, role, department, limit_exceeded, ip_address
                ) VALUES (%s, %s, %s, %s, %s, %s)
            """, (user_id, username, role, department, limit_exceeded, ip_address))
            
            conn.commit()
            
        except Exception as e:
            conn.rollback()
            print(f"Error logging rate limit violation: {e}")
        finally:
            cursor.close()
            conn.close()
    
    def get_logs(
        self,
        limit: int = 100,
        offset: int = 0,
        user_id: Optional[int] = None,
        department: Optional[str] = None,
        pii_detected: Optional[bool] = None,
        start_date: Optional[datetime] = None,
        end_date: Optional[datetime] = None
    ) -> List[Dict]:
        """
        Retrieve audit logs with filters.
        
        Args:
            limit: Maximum number of records
            offset: Pagination offset
            user_id: Filter by user ID
            department: Filter by department
            pii_detected: Filter by PII detection
            start_date: Filter by start date
            end_date: Filter by end date
            
        Returns:
            List of log entries
        """
        conn = self._get_connection()
        cursor = conn.cursor()
        
        query = "SELECT * FROM audit_logs WHERE 1=1"
        params = []
        
        if user_id:
            query += " AND user_id = %s"
            params.append(user_id)
        
        if department:
            query += " AND department = %s"
            params.append(department)
        
        if pii_detected is not None:
            query += " AND pii_detected = %s"
            params.append(pii_detected)
        
        if start_date:
            query += " AND created_at >= %s"
            params.append(start_date)
        
        if end_date:
            query += " AND created_at <= %s"
            params.append(end_date)
        
        query += " ORDER BY created_at DESC LIMIT %s OFFSET %s"
        params.extend([limit, offset])
        
        try:
            cursor.execute(query, params)
            columns = [desc[0] for desc in cursor.description]
            results = []
            
            for row in cursor.fetchall():
                results.append(dict(zip(columns, row)))
            
            return results
            
        finally:
            cursor.close()
            conn.close()
    
    def get_department_stats(self) -> List[Dict]:
        """Get usage statistics by department."""
        conn = self._get_connection()
        cursor = conn.cursor()
        
        try:
            cursor.execute("""
                SELECT 
                    department,
                    COUNT(*) as total_requests,
                    COUNT(CASE WHEN pii_detected THEN 1 END) as pii_detected_count,
                    SUM(redacted_count) as total_redactions,
                    COUNT(DISTINCT user_id) as unique_users
                FROM audit_logs
                GROUP BY department
                ORDER BY total_requests DESC
            """)
            
            columns = [desc[0] for desc in cursor.description]
            results = []
            
            for row in cursor.fetchall():
                results.append(dict(zip(columns, row)))
            
            return results
            
        finally:
            cursor.close()
            conn.close()
    
    def get_user_stats(self, user_id: int) -> Dict:
        """Get usage statistics for a specific user."""
        conn = self._get_connection()
        cursor = conn.cursor()
        
        try:
            cursor.execute("""
                SELECT 
                    COUNT(*) as total_requests,
                    COUNT(CASE WHEN pii_detected THEN 1 END) as pii_detected_count,
                    SUM(redacted_count) as total_redactions,
                    MAX(created_at) as last_request
                FROM audit_logs
                WHERE user_id = %s
            """, (user_id,))
            
            row = cursor.fetchone()
            columns = [desc[0] for desc in cursor.description]
            
            return dict(zip(columns, row)) if row else {}
            
        finally:
            cursor.close()
            conn.close()
    
    def get_pii_trends(self, days: int = 7) -> List[Dict]:
        """Get PII detection trends over time."""
        conn = self._get_connection()
        cursor = conn.cursor()
        
        try:
            cursor.execute("""
                SELECT 
                    DATE(created_at) as date,
                    COUNT(*) as total_requests,
                    COUNT(CASE WHEN pii_detected THEN 1 END) as pii_detected_count,
                    SUM(redacted_count) as total_redactions
                FROM audit_logs
                WHERE created_at >= NOW() - INTERVAL '%s days'
                GROUP BY DATE(created_at)
                ORDER BY date DESC
            """, (days,))
            
            columns = [desc[0] for desc in cursor.description]
            results = []
            
            for row in cursor.fetchall():
                result = dict(zip(columns, row))
                # Convert date to string for JSON serialization
                result['date'] = result['date'].isoformat()
                results.append(result)
            
            return results
            
        finally:
            cursor.close()
            conn.close()


# Singleton instance
audit_service = AuditLogService()
