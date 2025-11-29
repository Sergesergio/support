# Advanced Support System API

## 🚀 Quick Start

### Prerequisites

- Python 3.8 or higher
- pip (Python package manager)

### Installation

1. **Clone or download the project files**
2. **Install dependencies:**

   ```bash
   pip install -r requirements.txt
   ```

3. **Run the server:**

   ```bash
   python main.py
   ```

4. **Access the system:**
   - API Documentation: http://localhost:8000/docs
   - Alternative docs: http://localhost:8000/redoc
   - Health check: http://localhost:8000/health

## 📋 Features

### 🔐 Authentication & Security

- **User Registration & Login** - Secure account creation and authentication
- **JWT Token-based Security** - Modern, stateless authentication
- **Role-Based Access Control** - Different permissions for different user types
- **Password Management** - Change passwords, forgot/reset functionality
- **Account Security** - Account lockout after failed login attempts

### 🎫 Ticket Management

- **Create Support Tickets** - Easy ticket creation with categories and priorities
- **Advanced Filtering** - Filter by status, priority, category, assigned agent
- **Comments & Communication** - Add comments and internal notes
- **File Attachments** - Upload and download files related to tickets
- **Ticket Assignment** - Assign tickets to specific support agents
- **Escalation System** - Escalate tickets when needed

### 👥 User Roles

- **Customer** - Create tickets, view own tickets, provide feedback
- **Agent** - Handle assigned tickets, add comments, view unassigned tickets
- **Admin** - Full access, user management, analytics
- **Super Admin** - Complete system control

### 📊 Analytics & Reporting

- **Dashboard Analytics** - Overview of ticket statistics
- **SLA Reporting** - Service Level Agreement compliance tracking
- **Export Functionality** - Export ticket data in CSV/JSON formats
- **Activity Logging** - Complete audit trail of all actions

### 📚 Additional Features

- **Knowledge Base** - Create and search help articles
- **Agent Management** - Manage support team members
- **Response Templates** - Pre-written responses for common issues
- **Customer Feedback** - Rating and feedback system
- **Workload Distribution** - Track agent workloads

### API Structure

- **RESTful API** - Standard HTTP methods (GET, POST, PUT, DELETE)
- **JSON Communication** - All data exchanged in JSON format
- **Comprehensive Documentation** - Auto-generated API docs
- **Error Handling** - Proper HTTP status codes and error messages

## 🔑 API Endpoints

### Authentication

- `POST /auth/register` - Register new user
- `POST /auth/login` - User login
- `POST /auth/refresh` - Refresh access token
- `POST /auth/logout` - User logout
- `GET /auth/profile` - Get user profile
- `PUT /auth/profile` - Update profile
- `POST /auth/change-password` - Change password
- `POST /auth/forgot-password` - Request password reset
- `POST /auth/reset-password` - Reset password with token

### Ticket Management

- `POST /support/` - Create new support ticket
- `GET /tickets/` - Get tickets with filtering
- `POST /tickets/{id}/comments` - Add comment to ticket
- `POST /tickets/{id}/assign/{agent}` - Assign ticket to agent
- `POST /tickets/{id}/escalate` - Escalate ticket
- `POST /tickets/{id}/attachments` - Upload file attachment
- `GET /tickets/{id}/attachments/{file_id}` - Download attachment

### Analytics & Reporting

- `GET /analytics/dashboard` - Get dashboard data
- `GET /reports/export` - Export tickets report
- `GET /sla/report` - SLA compliance report

### Administration

- `GET /admin/users` - List all users (admin only)
- `PUT /admin/users/{id}/status` - Enable/disable user accounts

```bash
python main.py
```

### Production with Gunicorn

```bash
pip install gunicorn
gunicorn main:app -w 4 -k uvicorn.workers.UvicornWorker
```

### Docker Deployment

```dockerfile
FROM python:3.9-slim
WORKDIR /app
COPY requirements.txt .
RUN pip install -r requirements.txt
COPY . .
EXPOSE 8000
CMD ["uvicorn", "main:app", "--host", "0.0.0.0", "--port", "8000"]
```
