"""SQLAlchemy ORM models for SQLite database."""

from datetime import datetime
from sqlalchemy import Column, Integer, String, Float, DateTime, Text, Boolean, JSON
from sqlalchemy.orm import declarative_base

Base = declarative_base()


class NetworkEvent(Base):
    """Network flow events captured and analyzed."""
    __tablename__ = "network_events"

    id = Column(Integer, primary_key=True, index=True, autoincrement=True)
    timestamp = Column(DateTime, default=datetime.utcnow, index=True)
    src_ip = Column(String(45), index=True, nullable=False)
    dst_ip = Column(String(45), index=True, nullable=False)
    src_port = Column(Integer, nullable=False)
    dst_port = Column(Integer, index=True, nullable=False)
    protocol = Column(String(10), index=True, nullable=False)
    
    # Traffic metrics
    flow_duration = Column(Float, default=0.0)
    total_packets = Column(Integer, default=0)
    total_bytes = Column(Integer, default=0)
    bytes_per_sec = Column(Float, default=0.0)
    packets_per_sec = Column(Float, default=0.0)

    # ML Analysis
    prediction = Column(String(50), index=True, default="BENIGN")
    confidence = Column(Float, default=0.0)
    is_malicious = Column(Boolean, index=True, default=False)
    severity = Column(String(20), index=True, default="INFO")
    
    # Raw feature dump / explainability
    features_json = Column(JSON, nullable=True)


class ThreatAlert(Base):
    """Security alerts triggered by ML model or deterministic rules."""
    __tablename__ = "threat_alerts"

    id = Column(Integer, primary_key=True, index=True, autoincrement=True)
    timestamp = Column(DateTime, default=datetime.utcnow, index=True)
    title = Column(String(200), nullable=False)
    description = Column(Text, nullable=False)
    
    # Attacker / Target
    src_ip = Column(String(45), index=True, nullable=False)
    dst_ip = Column(String(45), index=True, nullable=False)
    dst_port = Column(Integer, nullable=True)
    protocol = Column(String(10), nullable=True)

    # Classification
    detection_type = Column(String(30), index=True, nullable=False)  # MACHINE_LEARNING or RULE_BASED
    threat_category = Column(String(50), index=True, nullable=False) # PortScan, DoS, BruteForce, Botnet, etc.
    severity = Column(String(20), index=True, nullable=False)        # LOW, MEDIUM, HIGH, CRITICAL
    confidence = Column(Float, default=1.0)
    
    # Remediation / SOC workflow
    status = Column(String(20), index=True, default="OPEN")         # OPEN, INVESTIGATING, RESOLVED, FALSE_POSITIVE
    details_json = Column(JSON, nullable=True)


class SystemLog(Base):
    """Security and operational audit logs."""
    __tablename__ = "system_logs"

    id = Column(Integer, primary_key=True, index=True, autoincrement=True)
    timestamp = Column(DateTime, default=datetime.utcnow, index=True)
    source = Column(String(50), default="SYSTEM")
    level = Column(String(20), default="INFO")
    message = Column(Text, nullable=False)


class DefensiveAction(Base):
    """Audit log of all Windows Defender Firewall defensive actions (blocks & unblocks)."""
    __tablename__ = "defensive_actions"

    id = Column(Integer, primary_key=True, index=True, autoincrement=True)
    timestamp = Column(DateTime, default=datetime.utcnow, index=True)
    ip = Column(String(45), index=True, nullable=False)
    action = Column(String(20), nullable=False)  # BLOCK, UNBLOCK, DRY_RUN
    rule_name = Column(String(100), nullable=False)
    threat_category = Column(String(50), default="General Attack")
    reason = Column(Text, nullable=False)
    duration_seconds = Column(Integer, default=300)
    is_active = Column(Boolean, default=True)
    firewall_success = Column(Boolean, default=False)
    admin_user = Column(String(50), default="SOC_Analyst")
    unblocked_at = Column(DateTime, nullable=True)


class ScanHistory(Base):
    """History of authorized network inventory and vulnerability port scans."""
    __tablename__ = "scan_history"

    id = Column(Integer, primary_key=True, index=True, autoincrement=True)
    timestamp = Column(DateTime, default=datetime.utcnow, index=True)
    target = Column(String(100), nullable=False)
    scan_type = Column(String(50), nullable=False)  # HOST_DISCOVERY, TCP_PORT_SCAN, SYN_SCAN
    hosts_found = Column(Integer, default=0)
    open_ports_count = Column(Integer, default=0)
    status = Column(String(20), default="COMPLETED")
    summary_json = Column(JSON, nullable=True)


class DiscoveredHost(Base):
    """Inventory of discovered local network hosts and their open ports."""
    __tablename__ = "discovered_hosts"

    id = Column(Integer, primary_key=True, index=True, autoincrement=True)
    timestamp = Column(DateTime, default=datetime.utcnow, index=True)
    scan_id = Column(Integer, index=True, nullable=True)
    ip = Column(String(45), index=True, nullable=False)
    mac = Column(String(30), nullable=True)
    hostname = Column(String(100), nullable=True)
    is_alive = Column(Boolean, default=True)
    latency_ms = Column(Float, default=0.0)
    open_ports_json = Column(JSON, nullable=True)  # List of {port, service, banner, state}


# =====================================================================
# CYBERSHIELD LMS (E-LEARNING PLATFORM) MODELS
# =====================================================================

class LMSUser(Base):
    """Students, Teachers, and Administrators for the E-Learning Platform."""
    __tablename__ = "lms_users"

    id = Column(Integer, primary_key=True, index=True, autoincrement=True)
    username = Column(String(64), unique=True, index=True, nullable=False)
    email = Column(String(128), unique=True, index=True, nullable=False)
    password_hash = Column(String(256), nullable=False)
    full_name = Column(String(128), nullable=False)
    role = Column(String(20), index=True, default="STUDENT")  # STUDENT, TEACHER, ADMIN
    avatar_url = Column(String(256), nullable=True)
    is_active = Column(Boolean, default=True)
    created_at = Column(DateTime, default=datetime.utcnow)
    last_login = Column(DateTime, nullable=True)


class LMSCourse(Base):
    """Academic and technical courses offered on the platform."""
    __tablename__ = "lms_courses"

    id = Column(Integer, primary_key=True, index=True, autoincrement=True)
    title = Column(String(160), nullable=False)
    description = Column(Text, nullable=False)
    category = Column(String(64), index=True, default="Cybersecurity")
    instructor_name = Column(String(128), default="Prof. CyberShield")
    thumbnail_url = Column(String(256), nullable=True)
    difficulty = Column(String(20), default="Beginner")  # Beginner, Intermediate, Advanced
    duration_hours = Column(Float, default=4.5)
    enrolled_count = Column(Integer, default=0)
    created_at = Column(DateTime, default=datetime.utcnow)


class LMSLesson(Base):
    """Individual course modules containing lecture notes and video links."""
    __tablename__ = "lms_lessons"

    id = Column(Integer, primary_key=True, index=True, autoincrement=True)
    course_id = Column(Integer, index=True, nullable=False)
    title = Column(String(160), nullable=False)
    content = Column(Text, nullable=False)
    video_url = Column(String(256), nullable=True)
    order_index = Column(Integer, default=1)
    duration_minutes = Column(Integer, default=15)


class LMSEnrollment(Base):
    """Tracks student enrollment and progress per course."""
    __tablename__ = "lms_enrollments"

    id = Column(Integer, primary_key=True, index=True, autoincrement=True)
    user_id = Column(Integer, index=True, nullable=False)
    course_id = Column(Integer, index=True, nullable=False)
    enrolled_at = Column(DateTime, default=datetime.utcnow)
    progress_percent = Column(Float, default=0.0)
    is_completed = Column(Boolean, default=False)
    completed_at = Column(DateTime, nullable=True)


class LMSQuiz(Base):
    """Assessment multiple-choice questions for course knowledge checks."""
    __tablename__ = "lms_quizzes"

    id = Column(Integer, primary_key=True, index=True, autoincrement=True)
    course_id = Column(Integer, index=True, nullable=False)
    question = Column(Text, nullable=False)
    option_a = Column(String(256), nullable=False)
    option_b = Column(String(256), nullable=False)
    option_c = Column(String(256), nullable=False)
    option_d = Column(String(256), nullable=False)
    correct_option = Column(String(1), nullable=False)  # 'A', 'B', 'C', 'D'
    explanation = Column(Text, nullable=True)


class LMSQuizAttempt(Base):
    """Quiz submission record with scoring and pass/fail outcome."""
    __tablename__ = "lms_quiz_attempts"

    id = Column(Integer, primary_key=True, index=True, autoincrement=True)
    user_id = Column(Integer, index=True, nullable=False)
    course_id = Column(Integer, index=True, nullable=False)
    score = Column(Integer, default=0)
    total_questions = Column(Integer, default=0)
    percentage = Column(Float, default=0.0)
    passed = Column(Boolean, default=False)
    attempted_at = Column(DateTime, default=datetime.utcnow)


# =====================================================================
# APPLICATION-LEVEL SECURITY EVENT & INVESTIGATION AUDIT MODELS
# =====================================================================

class SecurityEvent(Base):
    """
    Centralized HTTP-layer application security event telemetry.
    Captured non-intrusively by CyberShield middleware without storing sensitive credentials.
    """
    __tablename__ = "security_events"

    id = Column(Integer, primary_key=True, index=True, autoincrement=True)
    timestamp = Column(DateTime, default=datetime.utcnow, index=True)
    src_ip = Column(String(45), index=True, nullable=False)
    endpoint = Column(String(256), index=True, nullable=False)
    http_method = Column(String(10), nullable=False)
    status_code = Column(Integer, index=True, nullable=False)
    response_time_ms = Column(Float, default=0.0)
    user_agent = Column(Text, nullable=True)
    user_id = Column(Integer, nullable=True)
    payload_size = Column(Integer, default=0)
    is_suspicious = Column(Boolean, index=True, default=False)
    threat_indicator = Column(String(64), index=True, default="NORMAL")  # SQLI, XSS, BRUTE_FORCE, ANOMALY
    detection_engine = Column(String(32), default="RULE_BASED")          # RULE_BASED, ISOLATION_FOREST, RANDOM_FOREST
    metadata_json = Column(JSON, nullable=True)


class IncidentInvestigation(Base):
    """Audit case notes added by SOC Analysts during incident triage."""
    __tablename__ = "incident_investigations"

    id = Column(Integer, primary_key=True, index=True, autoincrement=True)
    incident_id = Column(Integer, index=True, nullable=False)  # References ThreatAlert.id
    analyst_name = Column(String(64), default="SOC_Analyst")
    timestamp = Column(DateTime, default=datetime.utcnow)
    note = Column(Text, nullable=False)
    previous_status = Column(String(30), default="OPEN")
    new_status = Column(String(30), nullable=False)

