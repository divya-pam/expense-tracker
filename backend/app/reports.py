import csv
import io
from fpdf import FPDF
from typing import List
from . import models

def generate_csv_report(expenses: List[models.Expense]):
    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow(["Date", "Title", "Amount", "Category", "Client", "Business", "Recurring", "Description"])
    
    for exp in expenses:
        writer.writerow([
            exp.timestamp.strftime("%Y-%m-%d"),
            exp.title,
            exp.amount,
            exp.category.name if exp.category else "Uncategorized",
            exp.client.name if exp.client else "N/A",
            "Yes" if exp.is_business else "No",
            "Yes" if exp.is_recurring else "No",
            exp.description or ""
        ])
    
    return output.getvalue()

def generate_pdf_report(user: models.User, expenses: List[models.Expense]):
    pdf = FPDF()
    pdf.add_page()
    pdf.set_font("Arial", "B", 16)
    pdf.cell(0, 10, f"Tax Report - {user.tax_year}", ln=True, align="C")
    pdf.set_font("Arial", "", 12)
    pdf.cell(0, 10, f"User: {user.email}", ln=True)
    pdf.cell(0, 10, f"Country: {user.country}", ln=True)
    pdf.ln(10)
    
    pdf.set_font("Arial", "B", 12)
    pdf.cell(40, 10, "Date", border=1)
    pdf.cell(60, 10, "Title", border=1)
    pdf.cell(30, 10, "Category", border=1)
    pdf.cell(30, 10, "Amount", border=1)
    pdf.cell(30, 10, "Type", border=1)
    pdf.ln()
    
    pdf.set_font("Arial", "", 10)
    total_deductible = 0
    for exp in expenses:
        if exp.is_business:
            pdf.cell(40, 10, exp.timestamp.strftime("%Y-%m-%d"), border=1)
            pdf.cell(60, 10, exp.title[:25], border=1)
            pdf.cell(30, 10, exp.category.name[:12] if exp.category else "N/A", border=1)
            pdf.cell(30, 10, f"{exp.amount:.2f}", border=1)
            pdf.cell(30, 10, "Business", border=1)
            pdf.ln()
            total_deductible += exp.amount
            
    pdf.ln(10)
    pdf.set_font("Arial", "B", 12)
    pdf.cell(0, 10, f"Total Deductible Expenses: {total_deductible:.2f} {user.currency}", ln=True)
    
    return pdf.output(dest='S').encode('latin-1')
