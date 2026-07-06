import os
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from app.core.database import engine, Base
from app.api import auth, logs, investigations, chat, reports, soar, stream, interviews, analytics

# Check for schema updates and recreate if columns are missing (simple auto-migration)
try:
    from sqlalchemy import inspect
    inspector = inspect(engine)
    tables = inspector.get_table_names()
    if 'users' in tables:
        columns_user = [col['name'] for col in inspector.get_columns('users')]
        columns_inv = [col['name'] for col in inspector.get_columns('investigations')] if 'investigations' in tables else []
        if 'role' not in columns_user or 'kb_rules' not in tables or 'agent_dialogue_json' not in columns_inv:
            print("Database schema mismatch detected (Phase 3 updates). Recreating database...")
            Base.metadata.drop_all(bind=engine)
except Exception as e:
    print(f"Migration check failed: {e}")

# Create SQLite database tables on startup
Base.metadata.create_all(bind=engine)

# Create default admin user and seed playbook rules on startup
try:
    from app.core.database import SessionLocal
    from app.db import models
    from app.core.security import get_password_hash
    db_session = SessionLocal()
    
    # 1. Admin seeding
    admin_user = db_session.query(models.User).filter(models.User.username == "admin").first()
    if not admin_user:
        hashed_pwd = get_password_hash("password123")
        db_admin = models.User(username="admin", hashed_password=hashed_pwd, role="admin")
        db_session.add(db_admin)
        db_session.commit()
        print("Default admin user created successfully.")
        
    # 2. Knowledge Base seeding
    if db_session.query(models.KnowledgeBaseRule).count() == 0:
        default_rules = [
            models.KnowledgeBaseRule(
                title="Firewall Blocking Policy",
                content="For any severity High or Critical incident involving network scanning, DDoS, or unauthorized connection attempts, the source IP must be blocked on the edge firewall. Standard local subnets (10.0.0.0/8, 192.168.0.0/16, 127.0.0.1) must never be blocked.",
                category="firewall"
            ),
            models.KnowledgeBaseRule(
                title="SSH / Host Access Policy",
                content="For authentication threats or SSH brute force attempts on host systems, lock the targeted account immediately using 'passwd -l [username]' and restrict SSH configuration to key-based authorization. Ensure root login is disabled in sshd_config.",
                category="access"
            ),
            models.KnowledgeBaseRule(
                title="SQL Injection Mitigation Policy",
                content="For web application attacks (SQL Injection), block the attacking IP on the firewall. The application database queries must be converted to parameterized queries/Prepared Statements. Direct dynamic SQL string concatenation is strictly prohibited.",
                category="general"
            )
        ]
        db_session.add_all(default_rules)
        db_session.commit()
        print("Default Knowledge Base rules seeded successfully.")
        
    db_session.close()
except Exception as e:
    print(f"Startup seeding failed: {e}")

app = FastAPI(
    title="AI Security Reasoning Engine",
    description="Phase 1 - AI Security Analyst Incidents Reasoning API",
    version="1.0.0"
)

# Set up CORS middleware to connect with React Frontend (typically running on localhost:5173)
origins = [
    "http://localhost:5173",
    "http://localhost:3000",
    "http://127.0.0.1:5173",
    "http://127.0.0.1:3000",
]

app.add_middleware(
    CORSMiddleware,
    allow_origins=origins,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Mount Routers
app.include_router(auth.router)
app.include_router(logs.router)
app.include_router(investigations.router)
app.include_router(chat.router)
app.include_router(reports.router)
app.include_router(soar.router)
app.include_router(stream.router)
app.include_router(interviews.router)
app.include_router(analytics.router)

@app.get("/")
def read_root():
    return {"status": "AI Security Reasoning Engine API is operational"}
