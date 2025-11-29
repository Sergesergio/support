from fastapi import FastAPI, HTTPException, Form, Query, UploadFile, File, Depends, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from pydantic import BaseModel, EmailStr
from typing import List, Optional, Dict, Any
from datetime import datetime, timedelta
import json
import os
import uuid
from enum import Enum
import base64
import hashlib
import secrets

# Import authentication dependencies
try:
    import jwt
    from passlib.context import CryptContext
    JWT_AVAILABLE = True
except ImportError as e:
    print("Missing required packages. Please install them with:")
    print("pip install PyJWT passlib[bcrypt] python-multipart email-validator cryptography")
    JWT_AVAILABLE = False
    raise e

app = FastAPI(
    title="Advanced Support System API with Authentication",
    description="Scalable support ticket system with authentication and RBAC",
    version="3.0.0"
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Security Configuration
SECRET_KEY = os.getenv("SECRET_KEY", secrets.token_urlsafe(32))
ALGORITHM = "HS256"
ACCESS_TOKEN_EXPIRE_MINUTES = 30
REFRESH_TOKEN_EXPIRE_DAYS = 7

# Password hashing
pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto")
security = HTTPBearer()

# Data files
TICKETS_FILE = "support_tickets.json"
CATEGORIES_FILE = "ticket_categories.json"
AGENTS_FILE = "support_agents.json"
KNOWLEDGE_BASE_FILE = "knowledge_base.json"
FEEDBACK_FILE = "ticket_feedback.json"
TEMPLATES_FILE = "response_templates.json"
USERS_FILE = "users.json"
SESSIONS_FILE = "user_sessions.json"

# Enums
class TicketStatus(str, Enum):
    OPEN = "open"
    IN_PROGRESS = "in-progress"
    WAITING_CUSTOMER = "waiting-customer"
    RESOLVED = "resolved"
    CLOSED = "closed"
    ESCALATED = "escalated"

class TicketPriority(str, Enum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    URGENT = "urgent"
    CRITICAL = "critical"

class TicketCategory(str, Enum):
    TECHNICAL = "technical"
    BILLING = "billing"
    ACCOUNT = "account"
    FEATURE_REQUEST = "feature-request"
    BUG_REPORT = "bug-report"
    GENERAL = "general"

class UserRole(str, Enum):
    CUSTOMER = "customer"
    AGENT = "agent"
    ADMIN = "admin"
    SUPER_ADMIN = "super_admin"

# Authentication Models
class UserRegistration(BaseModel):
    email: EmailStr
    password: str
    full_name: str
    role: Optional[UserRole] = UserRole.CUSTOMER
    phone: Optional[str] = None
    company: Optional[str] = None

class UserLogin(BaseModel):
    email: EmailStr
    password: str

class UserProfile(BaseModel):
    email: EmailStr
    full_name: str
    role: UserRole
    phone: Optional[str] = None
    company: Optional[str] = None
    is_active: bool = True

class PasswordReset(BaseModel):
    email: EmailStr

class PasswordResetConfirm(BaseModel):
    token: str
    new_password: str

class PasswordChange(BaseModel):
    current_password: str
    new_password: str

class TokenResponse(BaseModel):
    access_token: str
    refresh_token: str
    token_type: str = "bearer"
    expires_in: int

# Enhanced Models (keeping existing ones)
class SupportTicket(BaseModel):
    name: str
    email: str
    subject: str
    message: str
    priority: Optional[TicketPriority] = TicketPriority.MEDIUM
    category: Optional[TicketCategory] = TicketCategory.GENERAL
    phone: Optional[str] = None
    company: Optional[str] = None

class TicketComment(BaseModel):
    ticket_id: str
    comment: str
    is_internal: Optional[bool] = False

class Agent(BaseModel):
    name: str
    email: str
    department: str
    specialization: Optional[List[str]] = []

class KnowledgeBaseArticle(BaseModel):
    title: str
    content: str
    category: str
    tags: Optional[List[str]] = []

class TicketFeedback(BaseModel):
    ticket_id: str
    rating: int  # 1-5
    comment: Optional[str] = None

class ResponseTemplate(BaseModel):
    name: str
    subject: str
    content: str
    category: Optional[str] = None

# Utility functions (keeping existing ones + new auth functions)
def load_json_file(filename: str) -> list:
    if not os.path.exists(filename):
        return []
    try:
        with open(filename, 'r', encoding='utf-8') as f:
            return json.load(f)
    except (json.JSONDecodeError, FileNotFoundError):
        return []

def save_json_file(filename: str, data: list):
    with open(filename, 'w', encoding='utf-8') as f:
        json.dump(data, f, indent=2, default=str, ensure_ascii=False)

def log_activity(ticket_id: str, action: str, details: str = "", user_id: str = None):
    """Log ticket activities for audit trail"""
    activities = load_json_file("ticket_activities.json")
    activity = {
        "id": str(uuid.uuid4()),
        "ticket_id": ticket_id,
        "action": action,
        "details": details,
        "user_id": user_id,
        "timestamp": datetime.now().isoformat()
    }
    activities.append(activity)
    save_json_file("ticket_activities.json", activities)

# Authentication utility functions
def hash_password(password: str) -> str:
    """Hash a password"""
    return pwd_context.hash(password)

def verify_password(plain_password: str, hashed_password: str) -> bool:
    """Verify a password"""
    return pwd_context.verify(plain_password, hashed_password)

def create_access_token(data: dict, expires_delta: Optional[timedelta] = None):
    """Create JWT access token"""
    to_encode = data.copy()
    if expires_delta:
        expire = datetime.utcnow() + expires_delta
    else:
        expire = datetime.utcnow() + timedelta(minutes=ACCESS_TOKEN_EXPIRE_MINUTES)
    
    to_encode.update({"exp": expire, "type": "access"})
    return jwt.encode(to_encode, SECRET_KEY, algorithm=ALGORITHM)

def create_refresh_token(data: dict):
    """Create JWT refresh token"""
    to_encode = data.copy()
    expire = datetime.utcnow() + timedelta(days=REFRESH_TOKEN_EXPIRE_DAYS)
    to_encode.update({"exp": expire, "type": "refresh"})
    return jwt.encode(to_encode, SECRET_KEY, algorithm=ALGORITHM)

def decode_token(token: str) -> dict:
    """Decode JWT token"""
    try:
        payload = jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM])
        return payload
    except jwt.ExpiredSignatureError:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Token has expired"
        )
    except (jwt.InvalidTokenError, jwt.DecodeError, jwt.InvalidSignatureError):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid token"
        )

def get_user_by_email(email: str) -> Optional[dict]:
    """Get user by email"""
    users = load_json_file(USERS_FILE)
    return next((user for user in users if user["email"] == email), None)

def get_user_by_id(user_id: str) -> Optional[dict]:
    """Get user by ID"""
    users = load_json_file(USERS_FILE)
    return next((user for user in users if user["id"] == user_id), None)

async def get_current_user(credentials: HTTPAuthorizationCredentials = Depends(security)) -> dict:
    """Get current authenticated user"""
    try:
        payload = decode_token(credentials.credentials)
        if payload.get("type") != "access":
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid token type"
            )
        
        user_id = payload.get("sub")
        if not user_id:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid token payload"
            )
        
        user = get_user_by_id(user_id)
        if not user:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="User not found"
            )
        
        if not user.get("is_active", True):
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="User account is disabled"
            )
        
        return user
    except HTTPException:
        raise
    except Exception:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Could not validate credentials"
        )

def require_role(required_roles: List[UserRole]):
    """Decorator to require specific roles"""
    def role_checker(current_user: dict = Depends(get_current_user)) -> dict:
        user_role = UserRole(current_user.get("role", "customer"))
        if user_role not in required_roles:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Insufficient permissions"
            )
        return current_user
    return role_checker

# AUTHENTICATION ENDPOINTS

@app.post("/auth/register", response_model=dict)
async def register_user(user_data: UserRegistration):
    """Register a new user"""
    users = load_json_file(USERS_FILE)
    
    # Check if user already exists
    if get_user_by_email(user_data.email):
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="User with this email already exists"
        )
    
    # Create new user
    user_id = str(uuid.uuid4())
    new_user = {
        "id": user_id,
        "email": user_data.email,
        "password": hash_password(user_data.password),
        "full_name": user_data.full_name,
        "role": user_data.role.value,
        "phone": user_data.phone,
        "company": user_data.company,
        "is_active": True,
        "created_at": datetime.now().isoformat(),
        "last_login": None,
        "failed_login_attempts": 0,
        "account_locked_until": None
    }
    
    users.append(new_user)
    save_json_file(USERS_FILE, users)
    
    return {
        "success": True,
        "message": "User registered successfully",
        "user_id": user_id
    }

@app.post("/auth/login", response_model=TokenResponse)
async def login_user(login_data: UserLogin):
    """Authenticate user and return tokens"""
    user = get_user_by_email(login_data.email)
    
    if not user:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid email or password"
        )
    
    # Check if account is locked
    if user.get("account_locked_until"):
        locked_until = datetime.fromisoformat(user["account_locked_until"])
        if datetime.now() < locked_until:
            raise HTTPException(
                status_code=status.HTTP_423_LOCKED,
                detail="Account is temporarily locked due to multiple failed login attempts"
            )
    
    # Verify password
    if not verify_password(login_data.password, user["password"]):
        # Increment failed attempts
        users = load_json_file(USERS_FILE)
        user_index = next(i for i, u in enumerate(users) if u["id"] == user["id"])
        users[user_index]["failed_login_attempts"] = user.get("failed_login_attempts", 0) + 1
        
        # Lock account after 5 failed attempts
        if users[user_index]["failed_login_attempts"] >= 5:
            users[user_index]["account_locked_until"] = (datetime.now() + timedelta(minutes=30)).isoformat()
        
        save_json_file(USERS_FILE, users)
        
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid email or password"
        )
    
    # Check if user is active
    if not user.get("is_active", True):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Account is disabled"
        )
    
    # Reset failed attempts and update last login
    users = load_json_file(USERS_FILE)
    user_index = next(i for i, u in enumerate(users) if u["id"] == user["id"])
    users[user_index]["failed_login_attempts"] = 0
    users[user_index]["account_locked_until"] = None
    users[user_index]["last_login"] = datetime.now().isoformat()
    save_json_file(USERS_FILE, users)
    
    # Create tokens
    access_token = create_access_token({"sub": user["id"], "email": user["email"], "role": user["role"]})
    refresh_token = create_refresh_token({"sub": user["id"]})
    
    # Store session
    sessions = load_json_file(SESSIONS_FILE)
    session = {
        "id": str(uuid.uuid4()),
        "user_id": user["id"],
        "refresh_token": refresh_token,
        "created_at": datetime.now().isoformat(),
        "expires_at": (datetime.now() + timedelta(days=REFRESH_TOKEN_EXPIRE_DAYS)).isoformat(),
        "is_active": True
    }
    sessions.append(session)
    save_json_file(SESSIONS_FILE, sessions)
    
    return TokenResponse(
        access_token=access_token,
        refresh_token=refresh_token,
        expires_in=ACCESS_TOKEN_EXPIRE_MINUTES * 60
    )

@app.post("/auth/refresh", response_model=TokenResponse)
async def refresh_token(refresh_token: str = Form(...)):
    """Refresh access token using refresh token"""
    try:
        payload = decode_token(refresh_token)
        if payload.get("type") != "refresh":
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid token type"
            )
        
        user_id = payload.get("sub")
        user = get_user_by_id(user_id)
        
        if not user or not user.get("is_active", True):
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="User not found or inactive"
            )
        
        # Verify session exists and is active
        sessions = load_json_file(SESSIONS_FILE)
        session = next(
            (s for s in sessions if s["user_id"] == user_id and s["refresh_token"] == refresh_token and s["is_active"]),
            None
        )
        
        if not session:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid refresh token"
            )
        
        # Create new access token
        access_token = create_access_token({
            "sub": user["id"],
            "email": user["email"],
            "role": user["role"]
        })
        
        return TokenResponse(
            access_token=access_token,
            refresh_token=refresh_token,
            expires_in=ACCESS_TOKEN_EXPIRE_MINUTES * 60
        )
        
    except HTTPException:
        raise
    except Exception:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid refresh token"
        )

@app.post("/auth/logout")
async def logout_user(refresh_token: str = Form(...), current_user: dict = Depends(get_current_user)):
    """Logout user and invalidate session"""
    sessions = load_json_file(SESSIONS_FILE)
    
    # Find and deactivate session
    for i, session in enumerate(sessions):
        if session["user_id"] == current_user["id"] and session["refresh_token"] == refresh_token:
            sessions[i]["is_active"] = False
            sessions[i]["logged_out_at"] = datetime.now().isoformat()
            break
    
    save_json_file(SESSIONS_FILE, sessions)
    
    return {"success": True, "message": "Logged out successfully"}

@app.get("/auth/profile", response_model=UserProfile)
async def get_user_profile(current_user: dict = Depends(get_current_user)):
    """Get current user profile"""
    return UserProfile(
        email=current_user["email"],
        full_name=current_user["full_name"],
        role=UserRole(current_user["role"]),
        phone=current_user.get("phone"),
        company=current_user.get("company"),
        is_active=current_user.get("is_active", True)
    )

@app.put("/auth/profile")
async def update_user_profile(
    full_name: Optional[str] = Form(None),
    phone: Optional[str] = Form(None),
    company: Optional[str] = Form(None),
    current_user: dict = Depends(get_current_user)
):
    """Update user profile"""
    users = load_json_file(USERS_FILE)
    user_index = next(i for i, u in enumerate(users) if u["id"] == current_user["id"])
    
    if full_name:
        users[user_index]["full_name"] = full_name
    if phone:
        users[user_index]["phone"] = phone
    if company:
        users[user_index]["company"] = company
    
    users[user_index]["updated_at"] = datetime.now().isoformat()
    save_json_file(USERS_FILE, users)
    
    return {"success": True, "message": "Profile updated successfully"}

@app.post("/auth/change-password")
async def change_password(
    password_data: PasswordChange,
    current_user: dict = Depends(get_current_user)
):
    """Change user password"""
    # Verify current password
    if not verify_password(password_data.current_password, current_user["password"]):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Current password is incorrect"
        )
    
    # Update password
    users = load_json_file(USERS_FILE)
    user_index = next(i for i, u in enumerate(users) if u["id"] == current_user["id"])
    users[user_index]["password"] = hash_password(password_data.new_password)
    users[user_index]["password_changed_at"] = datetime.now().isoformat()
    save_json_file(USERS_FILE, users)
    
    return {"success": True, "message": "Password changed successfully"}

@app.post("/auth/forgot-password")
async def forgot_password(password_reset: PasswordReset):
    """Request password reset"""
    user = get_user_by_email(password_reset.email)
    
    if not user:
        # Don't reveal if email exists or not
        return {"success": True, "message": "If the email exists, a reset link has been sent"}
    
    # Generate reset token
    reset_token = secrets.token_urlsafe(32)
    
    # Store reset token (in real app, you'd send this via email)
    reset_requests = load_json_file("password_resets.json")
    reset_request = {
        "id": str(uuid.uuid4()),
        "user_id": user["id"],
        "token": reset_token,
        "created_at": datetime.now().isoformat(),
        "expires_at": (datetime.now() + timedelta(hours=1)).isoformat(),
        "used": False
    }
    reset_requests.append(reset_request)
    save_json_file("password_resets.json", reset_requests)
    
    return {
        "success": True,
        "message": "Password reset token generated",
        "reset_token": reset_token  # In real app, this would be sent via email
    }

@app.post("/auth/reset-password")
async def reset_password(reset_data: PasswordResetConfirm):
    """Reset password using token"""
    reset_requests = load_json_file("password_resets.json")
    
    # Find valid reset request
    reset_request = None
    for req in reset_requests:
        if (req["token"] == reset_data.token and 
            not req["used"] and 
            datetime.now() < datetime.fromisoformat(req["expires_at"])):
            reset_request = req
            break
    
    if not reset_request:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid or expired reset token"
        )
    
    # Update password
    users = load_json_file(USERS_FILE)
    user_index = next(i for i, u in enumerate(users) if u["id"] == reset_request["user_id"])
    users[user_index]["password"] = hash_password(reset_data.new_password)
    users[user_index]["password_changed_at"] = datetime.now().isoformat()
    save_json_file(USERS_FILE, users)
    
    # Mark reset request as used
    reset_request_index = next(i for i, req in enumerate(reset_requests) if req["id"] == reset_request["id"])
    reset_requests[reset_request_index]["used"] = True
    reset_requests[reset_request_index]["used_at"] = datetime.now().isoformat()
    save_json_file("password_resets.json", reset_requests)
    
    return {"success": True, "message": "Password reset successfully"}

# ADMIN ENDPOINTS
@app.get("/admin/users")
async def get_all_users(
    current_user: dict = Depends(require_role([UserRole.ADMIN, UserRole.SUPER_ADMIN])),
    limit: int = Query(50),
    offset: int = Query(0)
):
    """Get all users (admin only)"""
    users = load_json_file(USERS_FILE)
    
    # Remove sensitive data
    safe_users = []
    for user in users:
        safe_user = user.copy()
        safe_user.pop("password", None)
        safe_users.append(safe_user)
    
    total = len(safe_users)
    safe_users = safe_users[offset:offset + limit]
    
    return {
        "users": safe_users,
        "total": total,
        "limit": limit,
        "offset": offset
    }

@app.put("/admin/users/{user_id}/status")
async def update_user_status(
    user_id: str,
    is_active: bool = Form(...),
    current_user: dict = Depends(require_role([UserRole.ADMIN, UserRole.SUPER_ADMIN]))
):
    """Activate/deactivate user account"""
    users = load_json_file(USERS_FILE)
    user_index = next((i for i, u in enumerate(users) if u["id"] == user_id), None)
    
    if user_index is None:
        raise HTTPException(status_code=404, detail="User not found")
    
    users[user_index]["is_active"] = is_active
    users[user_index]["updated_at"] = datetime.now().isoformat()
    save_json_file(USERS_FILE, users)
    
    return {"success": True, "message": f"User {'activated' if is_active else 'deactivated'} successfully"}

# ENHANCED TICKET ENDPOINTS WITH AUTH

@app.post("/support/", response_model=dict)
async def create_support_ticket(
    issue: str = Form(...),
    name: str = Form(...),
    email: str = Form(...),
    subject: str = Form(default="Support Request"),
    priority: str = Form(default="medium"),
    category: str = Form(default="general"),
    phone: str = Form(default=""),
    company: str = Form(default=""),
    current_user: Optional[dict] = Depends(get_current_user) if security else None
):
    """Create a new support ticket"""
    tickets = load_json_file(TICKETS_FILE)
    
    ticket_id = str(uuid.uuid4())
    new_ticket = {
        "id": ticket_id,
        "name": name,
        "email": email,
        "subject": subject,
        "message": issue,
        "priority": priority,
        "category": category,
        "phone": phone or None,
        "company": company or None,
        "status": TicketStatus.OPEN,
        "assigned_agent": None,
        "admin_notes": None,
        "created_at": datetime.now().isoformat(),
        "updated_at": datetime.now().isoformat(),
        "comments": [],
        "attachments": [],
        "tags": [],
        "estimated_resolution": None,
        "customer_satisfaction": None,
        "created_by": current_user["id"] if current_user else None
    }
    
    tickets.append(new_ticket)
    save_json_file(TICKETS_FILE, tickets)
    log_activity(ticket_id, "CREATED", f"Ticket created by {name}", 
                current_user["id"] if current_user else None)
    
    return {
        "success": True,
        "message": "Support ticket created successfully",
        "ticket_id": ticket_id,
        "ticket_number": ticket_id[:8]
    }

@app.get("/tickets/", response_model=Dict[str, Any])
async def get_all_tickets(
    status: Optional[str] = Query(None),
    priority: Optional[str] = Query(None),
    category: Optional[str] = Query(None),
    agent: Optional[str] = Query(None),
    limit: Optional[int] = Query(50),
    offset: Optional[int] = Query(0),
    current_user: dict = Depends(get_current_user)
):
    """Get tickets with role-based filtering"""
    tickets = load_json_file(TICKETS_FILE)
    
    # Filter based on user role
    user_role = UserRole(current_user["role"])
    if user_role == UserRole.CUSTOMER:
        # Customers can only see their own tickets
        tickets = [t for t in tickets if t.get("email") == current_user["email"]]
    elif user_role == UserRole.AGENT:
        # Agents can see tickets assigned to them or unassigned
        tickets = [t for t in tickets if 
                  t.get("assigned_agent") == current_user["email"] or 
                  t.get("assigned_agent") is None]
    # Admins can see all tickets
    
    # Apply additional filters
    if status:
        tickets = [t for t in tickets if t["status"] == status]
    if priority:
        tickets = [t for t in tickets if t["priority"] == priority]
    if category:
        tickets = [t for t in tickets if t["category"] == category]
    if agent:
        tickets = [t for t in tickets if t.get("assigned_agent") == agent]
    
    # Sort by creation date
    tickets.sort(key=lambda x: x["created_at"], reverse=True)
    
    # Apply pagination
    total = len(tickets)
    tickets = tickets[offset:offset + limit]
    
    return {
        "tickets": tickets,
        "total": total,
        "limit": limit,
        "offset": offset,
        "has_more": offset + len(tickets) < total
    }

# Keep all existing endpoints but add authentication where needed
# ... (keeping all the existing endpoints from the original code)

@app.get("/health")
async def health_check():
    """Enhanced health check with system status"""
    tickets = load_json_file(TICKETS_FILE)
    users = load_json_file(USERS_FILE)
    
    return {
        "status": "healthy",
        "version": "3.0.0",
        "timestamp": datetime.now().isoformat(),
        "database": {
            "status": "connected",
            "total_tickets": len(tickets),
            "total_users": len(users)
        },
        "features": {
            "authentication": "enabled",
            "rbac": "enabled",
            "ticket_management": "enabled",
            "analytics": "enabled",
            "knowledge_base": "enabled",
            "agent_management": "enabled",
            "sla_tracking": "enabled"
        }
    }

if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=8000)