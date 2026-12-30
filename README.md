 CyberShield – Cybersecurity Awareness and Threat Detection Platform

CyberShield is a web-based cybersecurity awareness platform designed to help users identify suspicious messages, phishing URLs, digital arrest scams and potentially malicious Android applications.

It provides a simple interface to analyse suspicious content, understand potential threats and learn how to stay safe online.

🚀 Features

- User Authentication: Secure registration and login system.
- Dashboard: Centralised dashboard for accessing scanning features.
- Message Scanner: Analyses suspicious messages for phishing and social-engineering patterns.
- URL Scanner: Checks URLs for suspicious patterns and available threat-intelligence indicators.
- Screenshot Scanner: Extracts text from uploaded screenshots using OCR and analyses the extracted content.
- APK Scanner: Performs static security checks on uploaded Android application packages.
- Risk Assessment: Displays risk levels and detected warning indicators.
- Scan History: Allows users to review previous scans.
- Security Recommendations: Provides suggestions to help users avoid online scams.

🛠️ Technologies Used

Technology| Purpose
Python| Backend programming
Flask| Web framework
HTML| Page structure
CSS| User interface styling
JavaScript| Frontend functionality
SQLite| Database storage
Tesseract OCR| Screenshot text extraction
Git| Version control
GitHub| Repository hosting
Render| Web application deployment

📂 Project Structure

CyberShield/
│
├── app.py
├── ml_model.py
├── requirements.txt
├── Dockerfile
├── Procfile
├── .gitignore
│
├── templates/
│   ├── login.html
│   ├── register.html
│   └── dashboard.html
│
├── static/
│   ├── css/
│   ├── js/
│   └── images/
│
└── data/

Note: The exact folders and files may vary depending on the final project version.

⚙️ Installation and Setup

1. Clone the repository

git clone https://github.com/shyamanandprasad123/CyberSheild.git

2. Open the project folder

cd CyberSheild

3. Create a virtual environment

python -m venv venv

4. Activate the environment

Windows:

venv\Scripts\activate

5. Install dependencies

pip install -r requirements.txt

6. Configure environment variables

Create a ".env" file and add the required configuration values.

Do not upload API keys, passwords or secret credentials to GitHub.

7. Run the application

python app.py

Open the local application in your browser using the address displayed by Flask.

🌐 Live Demo

CyberShield Web Application:

https://cybersheild-kaju.onrender.com/login

🧪 Testing

The application can be tested using:

- Suspicious SMS messages.
- Fake account verification messages.
- Digital arrest scam messages.
- Suspicious-looking URLs.
- Uploaded screenshots containing suspicious messages.
- Supported Android APK files.

Example demonstration URL:

http://paypal-secure-login.example.com/verify

This is a reserved example URL for testing and does not represent a real PayPal website.

🔐 Security Awareness

CyberShield is designed as an educational cybersecurity awareness tool. Its scan results are indicative and should not be considered a guarantee that a message, URL or application is safe or malicious.

Never share OTPs, passwords, banking PINs or confidential information with unknown people or websites.

📌 Project Information

Project Title: CyberShield – Cybersecurity Awareness and Threat Detection Platform

Project Category: Web-Based Cybersecurity Application

Department: Computer Science and Engineering

Version Control: Git and GitHub

Deployment Platform: Render

👨‍💻 Author

Shyamanand Prasad

📄 License

This project is developed for academic and educational purposes.
