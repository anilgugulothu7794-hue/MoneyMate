from collections import defaultdict
from datetime import date
import statistics

def predict_next_month(transactions):
    """Simple transparent baseline: average of the latest up to 3 months of expenses."""
    monthly = defaultdict(float)
    for t in transactions:
        if t["kind"] == "expense":
            monthly[t["txn_date"][:7]] += float(t["amount"])
    values = [monthly[m] for m in sorted(monthly)[-3:]]
    if not values:
        return {"amount": 0, "note": "Add expense records to generate a prediction."}
    prediction = round(sum(values) / len(values), 2)
    return {"amount": prediction, "note": "Baseline estimate using the average of your latest recorded expense months."}

def detect_unusual_expenses(transactions):
    expenses = [t for t in transactions if t["kind"] == "expense"]
    if len(expenses) < 5:
        return []
    amounts = [float(t["amount"]) for t in expenses]
    median = statistics.median(amounts)
    deviations = [abs(x-median) for x in amounts]
    mad = statistics.median(deviations) or 1
    threshold = median + 3 * mad
    return [t for t in expenses if float(t["amount"]) > threshold]

def spending_insights(transactions):
    expenses = [t for t in transactions if t["kind"] == "expense"]
    income = sum(float(t["amount"]) for t in transactions if t["kind"] == "income")
    spent = sum(float(t["amount"]) for t in expenses)
    messages = []
    if not transactions:
        return ["Add income and expense transactions to see your financial insights."]
    if income > 0:
        ratio = spent / income * 100
        messages.append(f"You have spent {ratio:.1f}% of your recorded income.")
        if ratio > 80:
            messages.append("Your recorded expenses are high compared with income. Review optional spending.")
        else:
            messages.append("Your recorded spending is below 80% of recorded income.")
    if expenses:
        by_category = defaultdict(float)
        for t in expenses:
            by_category[t["category"]] += float(t["amount"])
        top = max(by_category, key=by_category.get)
        messages.append(f"Your highest-spending category is {top}.")
    return messages
