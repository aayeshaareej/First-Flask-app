from flask import Flask, render_template, request, redirect, flash
from flask_sqlalchemy import SQLAlchemy
from flask_wtf import CSRFProtect
from wtforms import Form, StringField, EmailField, validators
import re

app = Flask(__name__)
app.config['SECRET_KEY'] = 'your-secret-key-change-this-in-production'
app.config['SQLALCHEMY_DATABASE_URI'] = 'sqlite:///firstapp.db'
app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False

# Session security settings
app.config['SESSION_PERMANENT'] = True
app.config['SESSION_COOKIE_SECURE'] = True
app.config['SESSION_COOKIE_HTTPONLY'] = True
app.config['SESSION_COOKIE_SAMESITE'] = 'Lax'

# Initialize extensions
db = SQLAlchemy(app)
csrf = CSRFProtect(app)

# Database model
class Student(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    fname = db.Column(db.String(100), nullable=False)
    lname = db.Column(db.String(100), nullable=False)
    email = db.Column(db.String(100), nullable=False)
    phone = db.Column(db.String(20), nullable=False)

    def __repr__(self):
        return f'<Student {self.id} - {self.fname}>'

# WTForms for input validation
class StudentForm(Form):
    fname = StringField('First Name', [
        validators.Length(min=1, max=100),
        validators.Regexp(r'^[a-zA-Z\s\-]+$', message="First name can only contain letters, spaces, and hyphens")
    ])
    lname = StringField('Last Name', [
        validators.Length(min=1, max=100),
        validators.Regexp(r'^[a-zA-Z\s\-]+$', message="Last name can only contain letters, spaces, and hyphens")
    ])
    email = EmailField('Email', [
        validators.Email(),
        validators.Length(max=100)
    ])
    phone = StringField('Phone', [
        validators.Length(max=20),
        validators.Regexp(r'^[\d\s\-\+\(\)]+$', message="Phone number can only contain digits, spaces, and basic phone characters")
    ])

# Custom input sanitization function
def sanitize_input(input_string):
    """Remove potentially dangerous characters"""
    if not input_string:
        return input_string
    # Remove SQL injection attempts
    sql_keywords = ['SELECT', 'INSERT', 'UPDATE', 'DELETE', 'DROP', 'UNION', 'OR', 'AND']
    sanitized = input_string
    for keyword in sql_keywords:
        sanitized = re.sub(re.escape(keyword), '', sanitized, flags=re.IGNORECASE)
    # Remove HTML tags to prevent XSS
    sanitized = re.sub(r'<[^>]*>', '', sanitized)
    # Escape special characters
    sanitized = sanitized.replace('"', '&quot;').replace("'", '&#x27;')
    return sanitized.strip()

# Custom error handlers
@app.errorhandler(404)
def not_found_error(error):
    return render_template('404.html'), 404

@app.errorhandler(500)
def internal_error(error):
    db.session.rollback()
    return render_template('500.html'), 500

@app.errorhandler(400)
def bad_request_error(error):
    return render_template('400.html'), 400

# Security headers
@app.after_request
def set_security_headers(response):
    response.headers['X-Content-Type-Options'] = 'nosniff'
    response.headers['X-Frame-Options'] = 'DENY'
    response.headers['X-XSS-Protection'] = '1; mode=block'
    return response

# ---------- ROUTES ----------

# Read + Create
@app.route('/', methods=['GET', 'POST'])
def index():
    form = StudentForm(request.form)
    
    if request.method == 'POST' and form.validate():
        try:
            # Sanitize inputs
            fname = sanitize_input(form.fname.data)
            lname = sanitize_input(form.lname.data)
            email = sanitize_input(form.email.data)
            phone = sanitize_input(form.phone.data)
            
            # Create new student
            new_student = Student(fname=fname, lname=lname, email=email, phone=phone)
            db.session.add(new_student)
            db.session.commit()
            flash('Student added successfully!', 'success')
            return redirect('/')
        except Exception as e:
            db.session.rollback()
            flash('An error occurred while adding the student.', 'error')
    
    # Read all students
    all_students = Student.query.all()
    return render_template('index.html', students=all_students, form=form)

# Update
@app.route('/update/<int:id>', methods=['GET', 'POST'])
def update(id):
    student = Student.query.get_or_404(id)
    form = StudentForm(request.form)
    
    if request.method == 'POST' and form.validate():
        try:
            # Sanitize inputs
            student.fname = sanitize_input(form.fname.data)
            student.lname = sanitize_input(form.lname.data)
            student.email = sanitize_input(form.email.data)
            student.phone = sanitize_input(form.phone.data)
            
            db.session.commit()
            flash('Student updated successfully!', 'success')
            return redirect('/')
        except Exception as e:
            db.session.rollback()
            flash('An error occurred while updating the student.', 'error')
    
    # Pre-populate form with existing data
    if request.method == 'GET':
        form.fname.data = student.fname
        form.lname.data = student.lname
        form.email.data = student.email
        form.phone.data = student.phone
    
    return render_template('update.html', student=student, form=form)

# Delete
@app.route('/delete/<int:id>')
def delete(id):
    try:
        student = Student.query.get_or_404(id)
        db.session.delete(student)
        db.session.commit()
        flash('Student deleted successfully!', 'success')
    except Exception as e:
        db.session.rollback()
        flash('An error occurred while deleting the student.', 'error')
    
    return redirect('/')

if __name__ == '__main__':
    with app.app_context():
        db.create_all()
    app.run(debug=True)