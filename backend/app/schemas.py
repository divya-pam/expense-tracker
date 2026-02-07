from pydantic import BaseModel, EmailStr, field_validator, ConfigDict
from typing import List, Optional
import re
from datetime import datetime

class CategoryBase(BaseModel):
    name: str
    icon: Optional[str] = None
    color: Optional[str] = None
    is_business: bool = False

class CategoryCreate(CategoryBase):
    pass

class Category(CategoryBase):
    id: int
    user_id: int

    model_config = ConfigDict(from_attributes=True)

class ClientBase(BaseModel):
    name: str
    email: Optional[str] = None

class ClientCreate(ClientBase):
    pass

class Client(ClientBase):
    id: int
    user_id: int

    model_config = ConfigDict(from_attributes=True)

class ExpenseBase(BaseModel):
    title: str
    amount: float
    description: Optional[str] = None
    category_id: int
    client_id: Optional[int] = None
    is_business: bool = True
    is_recurring: bool = False
    is_shared: bool = False

class ExpenseCreate(ExpenseBase):
    pass

class Expense(ExpenseBase):
    id: int
    timestamp: datetime
    user_id: int

    model_config = ConfigDict(from_attributes=True)

class UserBase(BaseModel):
    email: EmailStr

class UserCreate(UserBase):
    password: str

    @field_validator('password')
    @classmethod
    def password_complexity(cls, v: str) -> str:
        if len(v) < 8 or len(v) > 20:
            raise ValueError('Password must be between 8 and 20 characters')
        if not any(c.isupper() for c in v):
            raise ValueError('Password must contain at least one uppercase letter')
        if not any(c.islower() for c in v):
            raise ValueError('Password must contain at least one lowercase letter')
        if not any(c.isdigit() for c in v):
            raise ValueError('Password must contain at least one number')
        if not any(c in "@#$%!" for c in v):
            raise ValueError('Password must contain at least one special character (@#$%!)')
        return v

class User(UserBase):
    id: int
    currency: str
    monthly_income: Optional[float] = None
    country: str
    tax_year: int
    user_type: str
    partner_id: Optional[int] = None
    is_active: bool

    model_config = ConfigDict(from_attributes=True)

class Token(BaseModel):
    access_token: str
    token_type: str

class TokenData(BaseModel):
    email: Optional[str] = None

class ForgotPasswordRequest(BaseModel):
    email: EmailStr

class ResetPasswordRequest(BaseModel):
    token: str
    new_password: str

    @field_validator('new_password')
    @classmethod
    def password_complexity(cls, v: str) -> str:
        if len(v) < 8 or len(v) > 20:
            raise ValueError('Password must be between 8 and 20 characters')
        if not any(c.isupper() for c in v):
            raise ValueError('Password must contain at least one uppercase letter')
        if not any(c.islower() for c in v):
            raise ValueError('Password must contain at least one lowercase letter')
        if not any(c.isdigit() for c in v):
            raise ValueError('Password must contain at least one number')
        if not any(c in "@#$%!" for c in v):
            raise ValueError('Password must contain at least one special character (@#$%!)')
        return v
