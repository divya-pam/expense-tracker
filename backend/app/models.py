from sqlalchemy import Column, Integer, String, Float, ForeignKey, DateTime, Boolean
from sqlalchemy.orm import relationship
from sqlalchemy.sql import func
from .db import Base

class User(Base):
    __tablename__ = "users"

    id = Column(Integer, primary_key=True, index=True)
    email = Column(String, unique=True, index=True)
    hashed_password = Column(String)
    currency = Column(String, default="USD")
    monthly_income = Column(Float, nullable=True)
    country = Column(String, default="US")
    tax_year = Column(Integer, default=2024)
    user_type = Column(String, default="individual") # individual, student, couple, contractor
    partner_id = Column(Integer, ForeignKey("users.id"), nullable=True) # For couples
    is_active = Column(Boolean, default=True)
    failed_login_attempts = Column(Integer, default=0)
    last_failed_login = Column(DateTime, nullable=True)
    lockout_until = Column(DateTime, nullable=True)
    reset_password_token = Column(String, unique=True, index=True, nullable=True)
    reset_password_expires = Column(DateTime, nullable=True)

    expenses = relationship("Expense", back_populates="owner")
    categories = relationship("Category", back_populates="owner")
    clients = relationship("Client", back_populates="owner")
    budgets = relationship("Budget", back_populates="owner")

class Client(Base):
    __tablename__ = "clients"

    id = Column(Integer, primary_key=True, index=True)
    name = Column(String, index=True)
    email = Column(String, nullable=True)
    user_id = Column(Integer, ForeignKey("users.id"))

    owner = relationship("User", back_populates="clients")
    expenses = relationship("Expense", back_populates="client")

class Category(Base):
    __tablename__ = "categories"

    id = Column(Integer, primary_key=True, index=True)
    name = Column(String, index=True)
    icon = Column(String, nullable=True)
    color = Column(String, nullable=True)
    is_business = Column(Boolean, default=False)
    user_id = Column(Integer, ForeignKey("users.id"))

    owner = relationship("User", back_populates="categories")
    expenses = relationship("Expense", back_populates="category")

class Expense(Base):
    __tablename__ = "expenses"

    id = Column(Integer, primary_key=True, index=True)
    title = Column(String, index=True)
    amount = Column(Float)
    description = Column(String, nullable=True)
    is_business = Column(Boolean, default=True)
    is_recurring = Column(Boolean, default=False)
    is_shared = Column(Boolean, default=False) # For couples
    timestamp = Column(DateTime(timezone=True), server_default=func.now())
    user_id = Column(Integer, ForeignKey("users.id"))
    category_id = Column(Integer, ForeignKey("categories.id"))
    client_id = Column(Integer, ForeignKey("clients.id"), nullable=True)

    owner = relationship("User", back_populates="expenses")
    category = relationship("Category", back_populates="expenses")
    client = relationship("Client", back_populates="expenses")

class Budget(Base):
    __tablename__ = "budgets"

    id = Column(Integer, primary_key=True, index=True)
    amount = Column(Float)
    month = Column(Integer)
    year = Column(Integer)
    user_id = Column(Integer, ForeignKey("users.id"))
    category_id = Column(Integer, ForeignKey("categories.id"))

    owner = relationship("User", back_populates="budgets")
