-- Users table
CREATE TABLE users (
    id SERIAL PRIMARY KEY,
    username VARCHAR(100) UNIQUE NOT NULL,
    email VARCHAR(255) UNIQUE NOT NULL,
    password_hash VARCHAR(255) NOT NULL,
    role VARCHAR(50) NOT NULL DEFAULT 'user',
    department VARCHAR(100),
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

-- Audit logs table
CREATE TABLE audit_logs (
    id SERIAL PRIMARY KEY,
    user_id INTEGER REFERENCES users(id),
    username VARCHAR(100),
    role VARCHAR(50),
    department VARCHAR(100),
    endpoint VARCHAR(255),
    request_method VARCHAR(10),
    request_data TEXT,
    response_data TEXT,
    pii_detected BOOLEAN DEFAULT FALSE,
    pii_types TEXT[],
    redacted_count INTEGER DEFAULT 0,
    status_code INTEGER,
    ip_address VARCHAR(50),
    user_agent TEXT,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

-- Rate limit violations table
CREATE TABLE rate_limit_violations (
    id SERIAL PRIMARY KEY,
    user_id INTEGER REFERENCES users(id),
    username VARCHAR(100),
    role VARCHAR(50),
    department VARCHAR(100),
    limit_exceeded INTEGER,
    ip_address VARCHAR(50),
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

-- Create indexes for better query performance
CREATE INDEX idx_audit_logs_user_id ON audit_logs(user_id);
CREATE INDEX idx_audit_logs_created_at ON audit_logs(created_at);
CREATE INDEX idx_audit_logs_department ON audit_logs(department);
CREATE INDEX idx_audit_logs_pii_detected ON audit_logs(pii_detected);
CREATE INDEX idx_rate_limit_violations_user_id ON rate_limit_violations(user_id);

-- Insert sample users with different roles
INSERT INTO users (username, email, password_hash, role, department) VALUES
('admin', 'admin@company.com', '$2b$12$LQv3c1yqBWVHxkd0LHAkCOYz6TtxMQJqhN8/LewY5GyJSawWMzUYy', 'admin', 'IT'),
('manager', 'manager@company.com', '$2b$12$LQv3c1yqBWVHxkd0LHAkCOYz6TtxMQJqhN8/LewY5GyJSawWMzUYy', 'manager', 'Finance'),
('user', 'user@company.com', '$2b$12$LQv3c1yqBWVHxkd0LHAkCOYz6TtxMQJqhN8/LewY5GyJSawWMzUYy', 'user', 'Finance'),
('junior', 'junior@company.com', '$2b$12$LQv3c1yqBWVHxkd0LHAkCOYz6TtxMQJqhN8/LewY5GyJSawWMzUYy', 'junior', 'Marketing');

-- Password for all users is: Password123!
