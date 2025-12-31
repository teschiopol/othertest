# Test

## Command

```bash
docker-compose up --build -d
```

This starts Flask app on `http://localhost:5050`

## Info

admin / Password123! - Unlimited, no PII Redaction
manager / Password123! - 100 req/hour
user / Password123! - 50 req/hour
junior / Password123! - 10 req/hour

## Endpoint

### Healt

```bash
curl -X GET http://localhost:5050/health \
  -H "Content-Type: application/json"
```

### Login to Get Token

```bash
curl -X POST http://localhost:5050/api/auth/login \
  -H "Content-Type: application/json" \
  -d '{
    "username": "admin",
    "password": "Password123!"
  }'
```

Response:

```json
{
  "access_token": "eyJ0eXAiOiJKV1QiLCJhbGc...",
  "user": {
    "id": 1,
    "username": "admin",
    "role": "admin",
    "department": "IT"
  }
}
```

### AI Request

```bash
curl -X POST http://localhost:5050/api/ai/chat \
  -H "Content-Type: application/json" \
  -H "Authorization: Bearer YOUR_TOKEN" \
  -d '{
    "message": "My email is john.doe@example.com and SSN is 123-45-6789"
  }'
```

**Admin Response** (no redaction):

```json
{
  "response": "I received your message... john.doe@example.com and your SSN is 123-45-6789",
  "metadata": {
    "model": "gpt-4",
    "tokens": 150
  }
}
```

**Junior User Response** (redacted):

```json
{
  "response": "I received your message... [REDACTED_EMAIL_ADDRESS] and your SSN is [REDACTED_US_SSN]",
  "metadata": {
    "model": "gpt-4",
    "tokens": 150
  }
}
```

### AI Document analysis with PII protection

```bash
curl -X POST http://localhost:5050/api/ai/analyze \
  -H "Authorization: Bearer TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"text": "Contract for John Doe (SSN: 123-45-6789)..."}'
```

### User profile with usage stats

```bash
curl http://localhost:5050/api/user/profile \
  -H "Authorization: Bearer TOKEN"
```

Response:

```json
{
  "user": {
    "id": 3,
    "username": "junior",
    "role": "junior",
    "department": "Marketing"
  },
  "stats": {
    "total_requests": 15,
    "pii_detected_count": 8,
    "total_redactions": 23,
    "last_request": "2024-12-30T10:30:00"
  },
  "rate_limit": {
    "role": "junior",
    "limit": 10,
    "used": 7,
    "remaining": 3,
    "reset_in_seconds": 2400
  }
}
```

Only usage

```bash
curl http://localhost:5050/api/user/usage \
  -H "Authorization: Bearer TOKEN"
```

### List users

```bash
curl http://localhost:5050/api/admin/users \
  -H "Authorization: Bearer TOKEN"
```

### Retrieve audit logs with filters

```bash
curl "http://localhost:5050/api/admin/logs?department=Finance&pii_detected=true&limit=50" \
  -H "Authorization: Bearer ADMIN_TOKEN"
```

Query Parameters:

- `limit` - Number of records (default: 100)
- `offset` - Pagination offset
- `user_id` - Filter by user
- `department` - Filter by department
- `pii_detected` - Filter by PII detection (true/false)

### Usage statistics by department

```bash
curl http://localhost:5050/api/admin/stats/departments \
  -H "Authorization: Bearer ADMIN_TOKEN"
```

Response:

```json
{
  "departments": [
    {
      "department": "Finance",
      "total_requests": 1250,
      "pii_detected_count": 340,
      "total_redactions": 890,
      "unique_users": 12
    },
    {
      "department": "Marketing",
      "total_requests": 890,
      "pii_detected_count": 120,
      "total_redactions": 310,
      "unique_users": 8
    }
  ]
}
```

### PII detection trends over time

```bash
curl "http://localhost:5050/api/admin/stats/pii-trends?days=7" \
  -H "Authorization: Bearer ADMIN_TOKEN"
```

### Reset rate limit for a specific user

```bash
curl -X POST http://localhost:5050/api/admin/rate-limit/reset/3 \
  -H "Authorization: Bearer ADMIN_TOKEN"
```

### Test PII detection without logging

```bash
curl -X POST http://localhost:5050/api/test/pii-detection \
  -H "Authorization: Bearer TOKEN" \
  -H "Content-Type: application/json" \
  -d '{
    "text": "Contact John Doe at john.doe@company.com or call +1-555-123-4567. His SSN is 123-45-6789."
  }'
```

Response:

```json
{
  "original_text": "Contact John Doe at john.doe@company.com...",
  "redacted_text": "Contact [REDACTED_PERSON] at [REDACTED_EMAIL_ADDRESS] or call [REDACTED_PHONE_NUMBER]. His SSN is [REDACTED_US_SSN].",
  "pii_detected": [
    {
      "entity_type": "PERSON",
      "start": 8,
      "end": 16,
      "score": 0.85,
      "text": "John Doe"
    },
    {
      "entity_type": "EMAIL_ADDRESS",
      "start": 20,
      "end": 41,
      "score": 1.0,
      "text": "john.doe@company.com"
    }
  ],
  "pii_types": ["PERSON", "EMAIL_ADDRESS", "PHONE_NUMBER", "US_SSN"],
  "redaction_count": 4
}
```
