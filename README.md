# 🔐 VICI CRYPT – Secure Encrypted Chat Application

**Privacy-focused communication | AES-GCM Encryption | Flask | Supabase**

VICI CRYPT is a secure chat application developed to provide privacy-focused communication through message encryption, encrypted data storage, and user-controlled message decryption.

Unlike conventional chat interfaces that display messages directly in readable text, VICI CRYPT allows users to view messages in encrypted form and manually decrypt them whenever they want to access the original content.

🌐 **Live Application:** https://vici-crypt.vercel.app

💻 **GitHub Repository:** https://github.com/Chandramugi/VICI--CRYPT

---

## 📌 Project Overview

VICI CRYPT focuses on integrating modern web development technologies with cryptographic techniques to create a privacy-oriented messaging platform.

The application combines a frontend interface, Python Flask backend, Supabase database, authentication mechanisms, and AES-GCM encryption to provide a secure messaging experience.

The primary objective is to minimize the exposure of readable message content and give users greater control over accessing their conversations.

## 🎯 Key Features

- 🔐 **AES-GCM Encryption:** Uses authenticated encryption to protect message content.
- 🔒 **Encrypted Message Storage:** Stores encrypted message content in Supabase rather than ordinary readable message text.
- 👁️ **Encrypted Message Display:** Messages are displayed in encrypted form by default.
- 🔓 **Manual Decryption:** Users can decrypt messages on demand through the three-dot menu.
- 👤 **User Authentication:** Authentication and JWT-based authorization.
- 💬 **Chat Room Management:** Supports creating and joining chat rooms.
- 🛡️ **Database Security:** Supabase Row Level Security (RLS) policies help restrict unauthorized data access.
- 🌐 **Web-Based Interface:** Accessible through a browser.

## 🛠️ Technologies Used

| Technology | Purpose |
|---|---|
| HTML | Frontend structure |
| CSS | Styling and UI design |
| JavaScript | Frontend functionality and Web Crypto API |
| Python | Backend programming |
| Flask | Backend API and application logic |
| Supabase | Database and data storage |
| AES-GCM | Message encryption and decryption |
| Web Crypto API | Browser-based cryptographic operations |
| JWT | Token-based authentication and authorization |
| Supabase RLS | Database-level access control |
| Vercel | Frontend deployment |

## ⚙️ System Architecture

The application follows a frontend-backend-database architecture.

**1. Frontend Layer**
- Built using HTML, CSS, and JavaScript.
- Provides the chat interface and user interactions.
- Handles browser-based encryption and decryption using the Web Crypto API.

**2. Backend Layer**
- Developed using Python Flask.
- Handles API requests and application logic.
- Supports authentication and communication with Supabase.

**3. Database Layer**
- Powered by Supabase.
- Stores encrypted messages and chat-related information.
- Uses Row Level Security policies to control data access.

## 🔄 How VICI CRYPT Works

### Step 1: User Authentication
Users authenticate before accessing the chat application. Authentication tokens are used to authorize protected operations.

### Step 2: Chat Room Creation
Users can create chat rooms or join existing rooms to communicate.

### Step 3: Message Encryption
Before storage, message content is encrypted using AES-GCM through the Web Crypto API.

### Step 4: Encrypted Data Storage
The encrypted message content is stored in Supabase, reducing the exposure of readable message data in the database.

### Step 5: Encrypted Message Display
Messages are displayed in encrypted form within the chat interface instead of automatically showing their original text.

### Step 6: Manual Decryption
When a user wants to read a message, they can access the three-dot menu and select the manual decryption option.

The application then decrypts the message using the required cryptographic key and displays the readable content.

## 🔐 Security Implementation

VICI CRYPT incorporates multiple security mechanisms:

- **AES-GCM:** Provides confidentiality and authentication of encrypted message data.
- **Web Crypto API:** Performs cryptographic operations in the browser.
- **JWT:** Supports token-based authorization for protected backend operations.
- **Supabase Authentication:** Supports user authentication.
- **Row Level Security:** Enforces database access policies.
- **Encrypted Storage:** Minimizes the storage of readable message content.

**Security Note:** The actual security of the application depends on encryption-key generation, distribution, storage, and access controls. AES-GCM alone does not guarantee end-to-end encryption. Never expose secret keys or privileged Supabase credentials in frontend code or public repositories.

## 📂 Project Structure

```text
VICI-CRYPT/
│
├── backend/
│   ├── app.py
│   └── ...
│
├── frontend/
│   ├── index.html
│   ├── css/
│   ├── js/
│   └── ...
│
├── docs/
│   └── ...
│
├── requirements.txt
├── .gitignore
└── README.md
```

*Note: This is an illustrative structure. Adjust it to match the actual files and folders in your repository.*

## 💻 Installation and Setup

Follow these steps to run VICI CRYPT locally.

### Prerequisites

- Python 3.10 or later
- pip
- Git
- A Supabase account
- A modern web browser

### 1. Clone the Repository

```bash
git clone https://github.com/Chandramugi/VICI--CRYPT.git
```

### 2. Navigate to the Project Folder

```bash
cd VICI--CRYPT
```

### 3. Create a Virtual Environment

```bash
python -m venv .venv
```

Activate it on Windows PowerShell:

```powershell
.\.venv\Scripts\Activate.ps1
```

### 4. Install Dependencies

```bash
pip install -r requirements.txt
```

### 5. Configure Environment Variables

Create a `.env` file in the appropriate backend directory and configure the required environment variables.

Example:

```env
SUPABASE_URL=your_supabase_project_url
SUPABASE_KEY=your_supabase_appropriate_key
JWT_SECRET=your_jwt_secret
SECRET_KEY=your_flask_secret
```

Use the exact variable names expected by your application. Keep privileged Supabase keys and all secrets private.

### 6. Run the Flask Backend

```bash
python backend/app.py
```

The backend will start on the configured local address, typically:

```text
http://127.0.0.1:5000
```

### 7. Access the Frontend

Open the frontend using the local development setup configured for the project and connect it to the running Flask backend.

Ensure that the frontend API configuration points to the correct backend URL.

## 🚀 Future Enhancements

Potential improvements for future versions include:

- Advanced encryption-key management.
- Secure key exchange between chat participants.
- Multi-device synchronization.
- Improved session management.
- Enhanced security auditing.
- Additional privacy-focused messaging features.

## 📚 Learning Outcomes

Developing VICI CRYPT provided practical experience in:

- Full-stack web application development.
- Cryptographic implementation using AES-GCM.
- Browser-based encryption using the Web Crypto API.
- Python Flask backend development.
- Supabase database integration.
- Authentication and authorization.
- Database security using RLS.
- Application deployment and debugging.

## 🙏 Acknowledgement

I would like to express my sincere gratitude to **Vijay Sarathi Sir** for introducing this project idea and providing continuous guidance, technical support, and valuable suggestions throughout the development process.

His mentorship and encouragement played an important role in transforming this idea into a working application.

Thank you, Sir, for your support and for making this an enriching learning experience!

---

## 👩‍💻 Developer

**Chandramugi P S**

B.Tech – Artificial Intelligence and Data Science

🔗 GitHub: https://github.com/Chandramugi

🌐 Project: https://vici-crypt.vercel.app

---

**VICI CRYPT – Your Conversations. Your Privacy. Your Control.** 🔐

*Built with a focus on secure communication and privacy-oriented application development.*

#CyberSecurity #Cryptography #AESGCM #Python #Flask #Supabase #WebDevelopment
