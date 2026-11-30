"""Seed data generator for CyberShield E-Learning Platform.

Provides authentic courses, video lectures, assessments, and default role-based accounts:
- Student: student@cybershield.edu (Pass: Password@123)
- Teacher: teacher@cybershield.edu (Pass: Password@123)
- Admin: admin@cybershield.edu (Pass: Password@123)
"""

import hashlib
import logging
from sqlalchemy.orm import Session
from backend.app.database.models import LMSUser, LMSCourse, LMSLesson, LMSQuiz, LMSEnrollment

logger = logging.getLogger("LMS_Seed")


def hash_password(password: str) -> str:
    """Generate SHA-256 password hash with salt."""
    salt = "cybershield_secure_salt_2026"
    return hashlib.sha256((password + salt).encode('utf-8')).hexdigest()


COURSES_DATA = [
    {
        "title": "Applied Ethical Hacking & Network Penetration Testing",
        "description": "Master foundational network exploitation, TCP/IP reconnaissance, port scanning methodologies, privilege escalation, and vulnerability discovery in authorized lab environments.",
        "category": "Offensive Security",
        "instructor_name": "Dr. Sarah Chen, CISSP",
        "thumbnail_url": "https://images.unsplash.com/photo-1550751827-4bd374c3f58b?auto=format&fit=crop&w=600&q=80",
        "difficulty": "Intermediate",
        "duration_hours": 6.5,
        "lessons": [
            {
                "title": "Module 1: TCP/IP Stack & Three-Way Handshake Deep Dive",
                "content": "Understanding TCP flags (SYN, ACK, FIN, RST, PSH, URG), sequence numbering, and how port scanners abuse half-open states to identify listening services without completing the socket connection.",
                "video_url": "https://www.youtube.com/embed/5U7bLw1_nN8",
                "duration_minutes": 25,
                "order_index": 1
            },
            {
                "title": "Module 2: Network Reconnaissance & Port Scanning Techniques",
                "content": "Hands-on study of Nmap scan flags: SYN Stealth (-sS), TCP Connect (-sT), UDP Scan (-sU), and evasion flag probes (FIN, NULL, XMAS) used to bypass basic packet filters.",
                "video_url": "https://www.youtube.com/embed/4t4kBkMsDbQ",
                "duration_minutes": 35,
                "order_index": 2
            },
            {
                "title": "Module 3: Authentication Attacks & Brute-Force Defense",
                "content": "Analyzing SSH and FTP credential brute-force patterns, password spray tactics, automated tool signatures (Hydra, Patator), and how rate limiting mitigates automated attacks.",
                "video_url": "https://www.youtube.com/embed/6iZ_b5m29jQ",
                "duration_minutes": 30,
                "order_index": 3
            }
        ],
        "quizzes": [
            {
                "question": "Which TCP flag sequence is sent in a standard stealth 'half-open' port scan?",
                "option_a": "SYN from client -> SYN-ACK from server -> RST from client",
                "option_b": "SYN -> ACK -> FIN -> RST",
                "option_c": "ACK from client -> SYN-ACK from server",
                "option_d": "PSH-URG from client -> RST from server",
                "correct_option": "A",
                "explanation": "A TCP SYN stealth scan sends a SYN; upon receiving SYN-ACK from the listening port, it immediately sends RST to tear down the connection before completion."
            },
            {
                "question": "What is the primary indicator of an automated dictionary or brute-force attack against SSH?",
                "option_a": "High packet volume on port 80",
                "option_b": "Multiple rapid authentication failures from a single IP within a short sliding time window",
                "option_c": "UDP packet fragmentation",
                "option_d": "ICMP Echo Reply surges",
                "correct_option": "B",
                "explanation": "Brute-force attacks are characterized by rapid sequential login failures trying dictionary passwords against port 22."
            }
        ]
    },
    {
        "title": "Enterprise SOC Operations, SIEM & Threat Hunting",
        "description": "Step into the boots of a Tier-2 SOC Analyst. Learn event correlation, real-time alert triage, incident severity escalation, firewall mitigation, and false-positive suppression.",
        "category": "Defensive Security",
        "instructor_name": "Marcus Vance, Lead SOC Architect",
        "thumbnail_url": "https://images.unsplash.com/photo-1563986768609-322da13575f3?auto=format&fit=crop&w=600&q=80",
        "difficulty": "Advanced",
        "duration_hours": 8.0,
        "lessons": [
            {
                "title": "Module 1: The Modern Security Operations Center Architecture",
                "content": "Architecture of enterprise security operations: log ingestion pipelines, SIEM collectors, IDS/IPS sensors, correlation rules, incident lifecycle (NIST SP 800-61), and shift triage workflows.",
                "video_url": "https://www.youtube.com/embed/yFj0WdD9-2s",
                "duration_minutes": 30,
                "order_index": 1
            },
            {
                "title": "Module 2: Real-Time Incident Triage & Evidence Collection",
                "content": "Evaluating security alerts against telemetry evidence: source IP reputation, packet sizes, protocol anomalies, and differentiating legitimate user spikes from DoS surges.",
                "video_url": "https://www.youtube.com/embed/a9hK-L8t-pE",
                "duration_minutes": 40,
                "order_index": 2
            },
            {
                "title": "Module 3: Active Defense & Automated Host Firewall Mitigation",
                "content": "Implementing containment strategies: kernel-level firewall drops (Windows netsh / Linux iptables), IP quarantine timers, and avoiding accidental self-lockout via permanent whitelists.",
                "video_url": "https://www.youtube.com/embed/gW7O8f7_2xY",
                "duration_minutes": 35,
                "order_index": 3
            }
        ],
        "quizzes": [
            {
                "question": "In the NIST incident response lifecycle, what follows the Detection and Analysis phase?",
                "option_a": "Preparation",
                "option_b": "Containment, Eradication, and Recovery",
                "option_c": "Post-Incident Activity",
                "option_d": "Budget Allocation",
                "correct_option": "B",
                "explanation": "Once a security threat is detected and analyzed, the immediate next phase is Containment, Eradication, and Recovery to isolate the asset."
            },
            {
                "question": "Why is a permanent IP whitelist mandatory in an automated Intrusion Prevention System (IPS)?",
                "option_a": "To speed up machine learning predictions",
                "option_b": "To prevent accidental self-lockout of default gateways, DNS servers, and loopback services",
                "option_c": "To encrypt passwords",
                "option_d": "To store packet captures in SQLite",
                "correct_option": "B",
                "explanation": "A permanent whitelist ensures automated IPS rules never isolate essential infrastructure such as 127.0.0.1, the router gateway, or core DNS."
            }
        ]
    },
    {
        "title": "Web Application Security & OWASP Top 10 Exploitation Defense",
        "description": "Understand, test, and defend web applications against Injection flaws (SQLi), Cross-Site Scripting (XSS), Broken Object Level Authorization (BOLA), and Session Hijacking.",
        "category": "Application Security",
        "instructor_name": "Elena Rostova, AppSec Specialist",
        "thumbnail_url": "https://images.unsplash.com/photo-1526374965328-7f61d4dc18c5?auto=format&fit=crop&w=600&q=80",
        "difficulty": "Beginner",
        "duration_hours": 5.0,
        "lessons": [
            {
                "title": "Module 1: SQL Injection (SQLi) Mechanics & Prevention",
                "content": "In-depth breakdown of SQL injection vulnerabilities: tautology probes (' OR '1'='1' --), UNION SELECT extractions, blind boolean injection, and parameterized prepared statements.",
                "video_url": "https://www.youtube.com/embed/ciNHn38EyRc",
                "duration_minutes": 25,
                "order_index": 1
            },
            {
                "title": "Module 2: Cross-Site Scripting (XSS) Stored & Reflected",
                "content": "Analyzing malicious script payload injection, browser DOM execution contexts, cookie theft vectors, and defense using strict output encoding and Content Security Policy (CSP).",
                "video_url": "https://www.youtube.com/embed/EoaDgUgS6QA",
                "duration_minutes": 30,
                "order_index": 2
            }
        ],
        "quizzes": [
            {
                "question": "What is the most robust defensive technique against SQL injection in web backends?",
                "option_a": "Client-side input length checking",
                "option_b": "Parameterized queries (Prepared Statements) with ORM binding",
                "option_c": "Base64 encoding all request fields",
                "option_d": "Increasing database server RAM",
                "correct_option": "B",
                "explanation": "Prepared statements ensure user input is treated strictly as data parameters rather than executable SQL syntax commands."
            }
        ]
    },
    {
        "title": "Machine Learning & AI in Intrusion Detection Systems",
        "description": "Explore how modern cybersecurity platforms use Supervised Random Forest classifiers and Unsupervised Isolation Forests to identify known attacks and detect zero-day anomalies.",
        "category": "AI in Cybersecurity",
        "instructor_name": "Dr. Alan Mercer, ML Security Fellow",
        "thumbnail_url": "https://images.unsplash.com/photo-1555949963-aa79dcee981c?auto=format&fit=crop&w=600&q=80",
        "difficulty": "Intermediate",
        "duration_hours": 7.0,
        "lessons": [
            {
                "title": "Module 1: The CIC-IDS2017 Feature Benchmark",
                "content": "Deep analysis of 40 statistical flow features: Flow Duration, Forward/Backward Packet Lengths, Flag Ratios, and Inter-Arrival Times (IAT) used to train machine learning detectors.",
                "video_url": "https://www.youtube.com/embed/1v8pQp0b3hA",
                "duration_minutes": 30,
                "order_index": 1
            },
            {
                "title": "Module 2: Supervised vs. Unsupervised Anomaly Detection",
                "content": "Comparing Random Forest classification for known signatures against Isolation Forest anomaly scoring for unknown zero-day behaviors and novel payload spikes.",
                "video_url": "https://www.youtube.com/embed/8v_jZp1g1r0",
                "duration_minutes": 35,
                "order_index": 2
            }
        ],
        "quizzes": [
            {
                "question": "Why is an Unsupervised Anomaly Detection model (like Isolation Forest) valuable alongside a supervised classifier?",
                "option_a": "It runs faster than simple rules",
                "option_b": "It can flag previously unseen zero-day attacks that deviate from established normal traffic patterns without requiring labeled attack samples",
                "option_c": "It eliminates the need for firewalls",
                "option_d": "It replaces all HTTP logging",
                "correct_option": "B",
                "explanation": "Unsupervised models isolate anomalous outliers based on behavioral deviations from baseline normal data, making them ideal for catching novel or zero-day threats."
            }
        ]
    }
]


def seed_lms_database(db: Session):
    """Seed initial demo accounts, courses, lessons, and quizzes if database is empty."""
    try:
        # 1. Seed Demo Accounts
        if db.query(LMSUser).count() == 0:
            demo_users = [
                LMSUser(
                    username="student1",
                    email="student@cybershield.edu",
                    password_hash=hash_password("Password@123"),
                    full_name="Alex Mercer (Student)",
                    role="STUDENT",
                    avatar_url="https://images.unsplash.com/photo-1534528741775-53994a69daeb?auto=format&fit=crop&w=150&q=80"
                ),
                LMSUser(
                    username="prof_smith",
                    email="teacher@cybershield.edu",
                    password_hash=hash_password("Password@123"),
                    full_name="Prof. Ronald Smith (Instructor)",
                    role="TEACHER",
                    avatar_url="https://images.unsplash.com/photo-1507003211169-0a1dd7228f2d?auto=format&fit=crop&w=150&q=80"
                ),
                LMSUser(
                    username="soc_admin",
                    email="admin@cybershield.edu",
                    password_hash=hash_password("Password@123"),
                    full_name="Chief SOC Administrator",
                    role="ADMIN",
                    avatar_url="https://images.unsplash.com/photo-1500648767791-00dcc994a43e?auto=format&fit=crop&w=150&q=80"
                )
            ]
            db.add_all(demo_users)
            db.commit()
            logger.info("✓ LMS Demo accounts seeded: student, teacher, admin.")

        # 2. Seed Academic Courses
        if db.query(LMSCourse).count() == 0:
            for c_data in COURSES_DATA:
                course = LMSCourse(
                    title=c_data["title"],
                    description=c_data["description"],
                    category=c_data["category"],
                    instructor_name=c_data["instructor_name"],
                    thumbnail_url=c_data["thumbnail_url"],
                    difficulty=c_data["difficulty"],
                    duration_hours=c_data["duration_hours"],
                    enrolled_count=18
                )
                db.add(course)
                db.commit()
                db.refresh(course)

                # Add Lessons
                for l_data in c_data.get("lessons", []):
                    lesson = LMSLesson(
                        course_id=course.id,
                        title=l_data["title"],
                        content=l_data["content"],
                        video_url=l_data["video_url"],
                        duration_minutes=l_data["duration_minutes"],
                        order_index=l_data["order_index"]
                    )
                    db.add(lesson)

                # Add Quizzes
                for q_data in c_data.get("quizzes", []):
                    quiz = LMSQuiz(
                        course_id=course.id,
                        question=q_data["question"],
                        option_a=q_data["option_a"],
                        option_b=q_data["option_b"],
                        option_c=q_data["option_c"],
                        option_d=q_data["option_d"],
                        correct_option=q_data["correct_option"],
                        explanation=q_data["explanation"]
                    )
                    db.add(quiz)

                db.commit()
            logger.info("✓ LMS Courses, Lessons, and Assessment Quizzes successfully seeded.")

    except Exception as e:
        logger.error(f"Error seeding LMS database: {e}")
        db.rollback()
