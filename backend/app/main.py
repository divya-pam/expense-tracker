from datetime import timedelta
from typing import List, Optional
from fastapi import FastAPI, Depends, HTTPException, status, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.security import OAuth2PasswordBearer, OAuth2PasswordRequestForm
from sqlalchemy import func
from sqlalchemy.orm import Session
from jose import JWTError, jwt

from . import models, schemas, auth, db, reports
from .db import engine, get_db
from fastapi.responses import StreamingResponse, Response
from slowapi import Limiter, _rate_limit_exceeded_handler
from slowapi.util import get_remote_address
from slowapi.errors import RateLimitExceeded
from datetime import datetime, timezone

models.Base.metadata.create_all(bind=engine)

limiter = Limiter(key_func=get_remote_address)
app = FastAPI(title="Expense Tracker API")
app.state.limiter = limiter
app.add_exception_handler(RateLimitExceeded, _rate_limit_exceeded_handler)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:3000"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

oauth2_scheme = OAuth2PasswordBearer(tokenUrl="token")

async def get_current_user(token: str = Depends(oauth2_scheme), session: Session = Depends(get_db)):
    credentials_exception = HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Could not validate credentials",
        headers={"WWW-Authenticate": "Bearer"},
    )
    try:
        payload = jwt.decode(token, auth.SECRET_KEY, algorithms=[auth.ALGORITHM])
        email: str = payload.get("sub")
        if email is None:
            raise credentials_exception
        token_data = schemas.TokenData(email=email)
    except JWTError:
        raise credentials_exception
    user = session.query(models.User).filter(models.User.email == token_data.email).first()
    if user is None:
        raise credentials_exception
    return user

@app.post("/signup", response_model=schemas.User)
@limiter.limit("5/minute")
def signup(request: Request, user: schemas.UserCreate, session: Session = Depends(get_db)):
    db_user = session.query(models.User).filter(models.User.email == user.email).first()
    if db_user:
        raise HTTPException(status_code=400, detail="Email already registered")
    
    hashed_password = auth.get_password_hash(user.password)
    db_user = models.User(email=user.email, hashed_password=hashed_password)
    session.add(db_user)
    session.commit()
    session.refresh(db_user)
    
    # Pre-fill default Personal categories (as requested by user)
    default_categories = [
        {"name": "Rent 🏠", "color": "#8b5cf6", "is_business": False},
        {"name": "Groceries 🛒", "color": "#10b981", "is_business": False},
        {"name": "Utilities ⚡", "color": "#06b6d4", "is_business": False},
        {"name": "Transportation 🚗", "color": "#3b82f6", "is_business": False},
        {"name": "Insurance 🛡️", "color": "#737373", "is_business": False},
        {"name": "Food & Dining 🍝", "color": "#ef4444", "is_business": False},
        {"name": "Shopping 🛍️", "color": "#f59e0b", "is_business": False},
        {"name": "Entertainment 🎮", "color": "#ec4899", "is_business": False},
        {"name": "Travel ✈️", "color": "#3b82f6", "is_business": False},
        {"name": "Subscriptions 📺", "color": "#8b5cf6", "is_business": False},
        {"name": "Savings 💰", "color": "#10b981", "is_business": False},
        {"name": "Investments 📈", "color": "#10b981", "is_business": False},
        {"name": "Loan / Credit Card 💳", "color": "#ef4444", "is_business": False},
    ]
    for cat in default_categories:
        db_category = models.Category(
            name=cat["name"], 
            color=cat["color"], 
            is_business=cat["is_business"],
            user_id=db_user.id
        )
        session.add(db_category)
    session.commit()
    
    return db_user

@app.post("/token", response_model=schemas.Token)
@limiter.limit("10/minute")
def login_for_access_token(request: Request, form_data: OAuth2PasswordRequestForm = Depends(), session: Session = Depends(get_db)):
    user = session.query(models.User).filter(models.User.email == form_data.username).first()
    
    if user:
        # Check for account lockout
        if user.lockout_until and user.lockout_until > datetime.now():
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Account locked. Try again after {user.lockout_until.strftime('%H:%M:%S')}"
            )
            
        if not auth.verify_password(form_data.password, user.hashed_password):
            # Increment failed attempts
            user.failed_login_attempts += 1
            user.last_failed_login = datetime.now()
            
            if user.failed_login_attempts >= 5:
                # Lock for 15 minutes
                user.lockout_until = datetime.now() + timedelta(minutes=15)
                session.commit()
                raise HTTPException(
                    status_code=status.HTTP_403_FORBIDDEN,
                    detail="Too many failed attempts. Account locked for 15 minutes."
                )
            
            session.commit()
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Incorrect username or password",
                headers={"WWW-Authenticate": "Bearer"},
            )
        
        # Reset failed attempts on success
        user.failed_login_attempts = 0
        user.lockout_until = None
        session.commit()
    else:
        # Generic error for non-existent user to prevent user enumeration (though we checks email existence in signup)
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Incorrect username or password",
            headers={"WWW-Authenticate": "Bearer"},
        )

    access_token_expires = timedelta(minutes=auth.ACCESS_TOKEN_EXPIRE_MINUTES)
    access_token = auth.create_access_token(
        data={"sub": user.email}, expires_delta=access_token_expires
    )
    return {"access_token": access_token, "token_type": "bearer"}

@app.post("/forgot-password")
@limiter.limit("3/hour")
def forgot_password(request: Request, body: schemas.ForgotPasswordRequest, session: Session = Depends(get_db)):
    user = session.query(models.User).filter(models.User.email == body.email).first()
    if user:
        token = auth.generate_reset_token()
        user.reset_password_token = token
        user.reset_password_expires = datetime.now() + timedelta(minutes=30)
        session.commit()
        # In a real app, send an email here. For now, we'll just log it or return it ( insecure for production, but okay for this demo/local development)
        print(f"Password reset token for {user.email}: {token}")
        
    return {"message": "If the email is registered, a reset link has been sent."}

@app.post("/reset-password")
@limiter.limit("5/minute")
def reset_password(request: Request, body: schemas.ResetPasswordRequest, session: Session = Depends(get_db)):
    user = session.query(models.User).filter(
        models.User.reset_password_token == body.token,
        models.User.reset_password_expires > datetime.now()
    ).first()
    
    if not user:
        raise HTTPException(status_code=400, detail="Invalid or expired reset token")
    
    user.hashed_password = auth.get_password_hash(body.new_password)
    user.reset_password_token = None
    user.reset_password_expires = None
    session.commit()
    
    return {"message": "Password reset successful"}

@app.get("/users/me", response_model=schemas.User)
def read_users_me(current_user: models.User = Depends(get_current_user)):
    return current_user

@app.put("/users/me/onboarding", response_model=schemas.User)
def update_onboarding(
    currency: str, 
    monthly_income: float, 
    country: str = "US", 
    tax_year: int = 2024, 
    user_type: str = "individual",
    partner_id: Optional[int] = None,
    session: Session = Depends(get_db), 
    current_user: models.User = Depends(get_current_user)
):
    current_user.currency = currency
    current_user.monthly_income = monthly_income
    current_user.country = country
    current_user.tax_year = tax_year
    current_user.user_type = user_type
    current_user.partner_id = partner_id
    
    # Add hierarchical categories
    # Remove old default categories to avoid clutter and update to new structure
    session.query(models.Category).filter(models.Category.user_id == current_user.id).delete()
    
    category_presets = [
        # Personal - Essentials
        {"name": "Rent 🏠", "color": "#8b5cf6", "is_business": False},
        {"name": "Groceries 🛒", "color": "#10b981", "is_business": False},
        {"name": "Utilities ⚡", "color": "#06b6d4", "is_business": False},
        {"name": "Transportation 🚗", "color": "#3b82f6", "is_business": False},
        {"name": "Insurance 🛡️", "color": "#737373", "is_business": False},
        # Personal - Lifestyle
        {"name": "Food & Dining 🍝", "color": "#ef4444", "is_business": False},
        {"name": "Shopping 🛍️", "color": "#f59e0b", "is_business": False},
        {"name": "Entertainment 🎮", "color": "#ec4899", "is_business": False},
        {"name": "Travel ✈️", "color": "#3b82f6", "is_business": False},
        {"name": "Subscriptions 📺", "color": "#8b5cf6", "is_business": False},
        # Personal - Financial
        {"name": "Savings 💰", "color": "#10b981", "is_business": False},
        {"name": "Investments 📈", "color": "#10b981", "is_business": False},
        {"name": "Loan / Credit Card 💳", "color": "#ef4444", "is_business": False},
        
        # Business (Tax-Friendly)
        {"name": "Office Supplies", "color": "#ef4444", "is_business": True},
        {"name": "Software & Tools", "color": "#8b5cf6", "is_business": True},
        {"name": "Internet & Phone", "color": "#06b6d4", "is_business": True},
        {"name": "Travel (Business)", "color": "#3b82f6", "is_business": True},
        {"name": "Meals (Business)", "color": "#ef4444", "is_business": True},
        {"name": "Marketing", "color": "#f59e0b", "is_business": True},
        {"name": "Equipment", "color": "#10b981", "is_business": True},
        {"name": "Professional Services", "color": "#ec4899", "is_business": True},
    ]
    
    for cat in category_presets:
        db_category = models.Category(
            name=cat["name"], 
            color=cat["color"], 
            is_business=cat["is_business"],
            user_id=current_user.id
        )
        session.add(db_category)

    session.commit()
    session.refresh(current_user)
    return current_user

# --- Category Endpoints ---

@app.get("/categories", response_model=List[schemas.Category])
def get_categories(session: Session = Depends(get_db), current_user: models.User = Depends(get_current_user)):
    return session.query(models.Category).filter(models.Category.user_id == current_user.id).all()

@app.get("/clients", response_model=List[schemas.Client])
def get_clients(session: Session = Depends(get_db), current_user: models.User = Depends(get_current_user)):
    return session.query(models.Client).filter(models.Client.user_id == current_user.id).all()

@app.post("/clients", response_model=schemas.Client)
def create_client(client: schemas.ClientCreate, session: Session = Depends(get_db), current_user: models.User = Depends(get_current_user)):
    db_client = models.Client(**client.dict(), user_id=current_user.id)
    session.add(db_client)
    session.commit()
    session.refresh(db_client)
    return db_client

@app.delete("/clients/{client_id}")
def delete_client(client_id: int, session: Session = Depends(get_db), current_user: models.User = Depends(get_current_user)):
    db_client = session.query(models.Client).filter(models.Client.id == client_id, models.Client.user_id == current_user.id).first()
    if not db_client:
        raise HTTPException(status_code=404, detail="Client not found")
    session.delete(db_client)
    session.commit()
    return {"message": "Client deleted"}

@app.post("/categories", response_model=schemas.Category)
def create_category(category: schemas.CategoryCreate, session: Session = Depends(get_db), current_user: models.User = Depends(get_current_user)):
    db_category = models.Category(**category.dict(), user_id=current_user.id)
    session.add(db_category)
    session.commit()
    session.refresh(db_category)
    return db_category

@app.post("/categories/reset")
def reset_categories(session: Session = Depends(get_db), current_user: models.User = Depends(get_current_user)):
    # Delete all existing categories for this user
    session.query(models.Category).filter(models.Category.user_id == current_user.id).delete()
    
    category_presets = [
        # Personal - Essentials
        {"name": "Rent 🏠", "color": "#8b5cf6", "is_business": False},
        {"name": "Groceries 🛒", "color": "#10b981", "is_business": False},
        {"name": "Utilities ⚡", "color": "#06b6d4", "is_business": False},
        {"name": "Transportation 🚗", "color": "#3b82f6", "is_business": False},
        {"name": "Insurance 🛡️", "color": "#737373", "is_business": False},
        # Personal - Lifestyle
        {"name": "Food & Dining 🍝", "color": "#ef4444", "is_business": False},
        {"name": "Shopping 🛍️", "color": "#f59e0b", "is_business": False},
        {"name": "Entertainment 🎮", "color": "#ec4899", "is_business": False},
        {"name": "Travel ✈️", "color": "#3b82f6", "is_business": False},
        {"name": "Subscriptions 📺", "color": "#8b5cf6", "is_business": False},
        # Personal - Financial
        {"name": "Savings 💰", "color": "#10b981", "is_business": False},
        {"name": "Investments 📈", "color": "#10b981", "is_business": False},
        {"name": "Loan / Credit Card 💳", "color": "#ef4444", "is_business": False},
        
        # Business (Tax-Friendly)
        {"name": "Office Supplies", "color": "#ef4444", "is_business": True},
        {"name": "Software & Tools", "color": "#8b5cf6", "is_business": True},
        {"name": "Internet & Phone", "color": "#06b6d4", "is_business": True},
        {"name": "Travel (Business)", "color": "#3b82f6", "is_business": True},
        {"name": "Meals (Business)", "color": "#ef4444", "is_business": True},
        {"name": "Marketing", "color": "#f59e0b", "is_business": True},
        {"name": "Equipment", "color": "#10b981", "is_business": True},
        {"name": "Professional Services", "color": "#ec4899", "is_business": True},
    ]
    
    for cat in category_presets:
        db_category = models.Category(
            name=cat["name"], 
            color=cat["color"], 
            is_business=cat["is_business"],
            user_id=current_user.id
        )
        session.add(db_category)

    session.commit()
    return {"message": "Categories reset successfully"}

@app.put("/categories/{category_id}", response_model=schemas.Category)
def update_category(category_id: int, category: schemas.CategoryCreate, session: Session = Depends(get_db), current_user: models.User = Depends(get_current_user)):
    db_category = session.query(models.Category).filter(models.Category.id == category_id, models.Category.user_id == current_user.id).first()
    if not db_category:
        raise HTTPException(status_code=404, detail="Category not found")
    db_category.name = category.name
    session.commit()
    session.refresh(db_category)
    return db_category

@app.delete("/categories/{category_id}")
def delete_category(category_id: int, session: Session = Depends(get_db), current_user: models.User = Depends(get_current_user)):
    db_category = session.query(models.Category).filter(models.Category.id == category_id, models.Category.user_id == current_user.id).first()
    if not db_category:
        raise HTTPException(status_code=404, detail="Category not found")
    session.delete(db_category)
    session.commit()
    return {"message": "Category deleted"}

# --- Expense Endpoints ---

@app.get("/expenses", response_model=List[schemas.Expense])
def get_expenses(skip: int = 0, limit: int = 100, is_business: Optional[bool] = None, client_id: Optional[int] = None, session: Session = Depends(get_db), current_user: models.User = Depends(get_current_user)):
    query = session.query(models.Expense).filter(models.Expense.user_id == current_user.id)
    if is_business is not None:
        query = query.filter(models.Expense.is_business == is_business)
    if client_id is not None:
        query = query.filter(models.Expense.client_id == client_id)
    return query.offset(skip).limit(limit).all()

@app.post("/expenses", response_model=schemas.Expense)
def create_expense(expense: schemas.ExpenseCreate, session: Session = Depends(get_db), current_user: models.User = Depends(get_current_user)):
    db_expense = models.Expense(**expense.dict(), user_id=current_user.id)
    session.add(db_expense)
    session.commit()
    session.refresh(db_expense)
    return db_expense

@app.delete("/expenses/{expense_id}")
def delete_expense(expense_id: int, session: Session = Depends(get_db), current_user: models.User = Depends(get_current_user)):
    db_expense = session.query(models.Expense).filter(models.Expense.id == expense_id, models.Expense.user_id == current_user.id).first()
    if not db_expense:
        raise HTTPException(status_code=404, detail="Expense not found")
    session.delete(db_expense)
    session.commit()
    return {"message": "Expense deleted"}

# --- Analytics Endpoints ---

@app.get("/analytics/spending-by-category")
def get_spending_by_category(session: Session = Depends(get_db), current_user: models.User = Depends(get_current_user)):
    # Simple query to aggregate spending by category
    results = session.query(
        models.Category.name, 
        func.sum(models.Expense.amount).label("total")
    ).join(models.Expense).filter(models.Expense.user_id == current_user.id).group_by(models.Category.name).all()
    
    return [{"category": r[0], "amount": r[1]} for r in results]

# --- Reporting Endpoints ---

@app.get("/reports/csv")
def export_expenses_csv(session: Session = Depends(get_db), current_user: models.User = Depends(get_current_user)):
    expenses = session.query(models.Expense).filter(models.Expense.user_id == current_user.id).all()
    csv_content = reports.generate_csv_report(expenses)
    return Response(
        content=csv_content,
        media_type="text/csv",
        headers={"Content-Disposition": f"attachment; filename=expenses_{current_user.tax_year}.csv"}
    )

@app.get("/reports/pdf")
def export_tax_report_pdf(session: Session = Depends(get_db), current_user: models.User = Depends(get_current_user)):
    expenses = session.query(models.Expense).filter(models.Expense.user_id == current_user.id).all()
    pdf_content = reports.generate_pdf_report(current_user, expenses)
    return Response(
        content=pdf_content,
        media_type="application/pdf",
        headers={"Content-Disposition": f"attachment; filename=tax_report_{current_user.tax_year}.pdf"}
    )
