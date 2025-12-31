import redis
from datetime import datetime, timedelta
from typing import Tuple, Optional
import os

class RateLimitService:
    """
    Redis-based rate limiting service with role-based quotas.
    """
    
    # Define rate limits per role (requests per hour)
    ROLE_LIMITS = {
        'admin': None,  # Unlimited
        'manager': 100,
        'user': 50,
        'junior': 10
    }
    
    def __init__(self, redis_url: str = None):
        """Initialize Redis connection."""
        redis_url = redis_url or os.environ.get('REDIS_URL', 'redis://localhost:6379/0')
        self.redis_client = redis.from_url(redis_url, decode_responses=True)
        self.window_seconds = 3600  # 1 hour window
    
    def check_rate_limit(
        self, 
        user_id: int, 
        role: str
    ) -> Tuple[bool, int, int]:
        """
        Check if user has exceeded rate limit.
        
        Args:
            user_id: User ID
            role: User role
            
        Returns:
            Tuple of (allowed, current_count, limit)
        """
        # Get limit for role
        limit = self.ROLE_LIMITS.get(role, self.ROLE_LIMITS['user'])
        
        # Admin has no limits
        if limit is None:
            return True, 0, 0
        
        # Create Redis key for user
        key = f"rate_limit:user:{user_id}"
        
        try:
            # Get current count
            current_count = self.redis_client.get(key)
            current_count = int(current_count) if current_count else 0
            
            # Check if limit exceeded
            if current_count >= limit:
                return False, current_count, limit
            
            # Increment counter
            pipe = self.redis_client.pipeline()
            pipe.incr(key)
            
            # Set expiration on first request
            if current_count == 0:
                pipe.expire(key, self.window_seconds)
            
            pipe.execute()
            
            return True, current_count + 1, limit
            
        except redis.RedisError as e:
            print(f"Redis error in rate limiting: {e}")
            # Fail open - allow request if Redis is down
            return True, 0, limit
    
    def get_remaining_requests(self, user_id: int, role: str) -> Tuple[int, int]:
        """
        Get remaining requests for user.
        
        Args:
            user_id: User ID
            role: User role
            
        Returns:
            Tuple of (remaining, limit)
        """
        limit = self.ROLE_LIMITS.get(role, self.ROLE_LIMITS['user'])
        
        if limit is None:
            return -1, -1  # Unlimited
        
        key = f"rate_limit:user:{user_id}"
        
        try:
            current_count = self.redis_client.get(key)
            current_count = int(current_count) if current_count else 0
            remaining = max(0, limit - current_count)
            return remaining, limit
        except redis.RedisError:
            return limit, limit
    
    def get_ttl(self, user_id: int) -> int:
        """
        Get time until rate limit resets (in seconds).
        
        Args:
            user_id: User ID
            
        Returns:
            Seconds until reset (0 if no limit active)
        """
        key = f"rate_limit:user:{user_id}"
        
        try:
            ttl = self.redis_client.ttl(key)
            return max(0, ttl) if ttl > 0 else 0
        except redis.RedisError:
            return 0
    
    def reset_user_limit(self, user_id: int) -> bool:
        """
        Reset rate limit for a user (admin function).
        
        Args:
            user_id: User ID
            
        Returns:
            True if successful
        """
        key = f"rate_limit:user:{user_id}"
        
        try:
            self.redis_client.delete(key)
            return True
        except redis.RedisError as e:
            print(f"Error resetting rate limit: {e}")
            return False
    
    def get_usage_stats(self, user_id: int, role: str) -> dict:
        """
        Get comprehensive usage statistics for a user.
        
        Args:
            user_id: User ID
            role: User role
            
        Returns:
            Dictionary with usage stats
        """
        remaining, limit = self.get_remaining_requests(user_id, role)
        ttl = self.get_ttl(user_id)
        
        used = limit - remaining if limit > 0 else 0
        
        return {
            'role': role,
            'limit': limit if limit is not None else 'unlimited',
            'used': used,
            'remaining': remaining if limit is not None else 'unlimited',
            'reset_in_seconds': ttl,
            'reset_at': (datetime.now() + timedelta(seconds=ttl)).isoformat() if ttl > 0 else None
        }


# Singleton instance
rate_limit_service = RateLimitService()
