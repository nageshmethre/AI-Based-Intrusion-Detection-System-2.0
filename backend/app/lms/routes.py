"""FastAPI routes for the CyberShield E-Learning Platform (LMS)."""

from fastapi import APIRouter, Depends, HTTPException, Query, Header
from sqlalchemy.orm import Session
from sqlalchemy import desc
from typing import Optional, List, Dict, Any
from datetime import datetime

from backend.app.database.connection import get_db
from backend.app.database.models import (
    LMSUser, LMSCourse, LMSLesson, LMSEnrollment, LMSQuiz, LMSQuizAttempt
)
from backend.app.lms.schemas import (
    UserRegisterRequest, UserLoginRequest, UserResponse,
    CourseResponse, CourseDetailResponse, CourseCreateRequest,
    LessonResponse, QuizQuestionResponse, QuizSubmissionRequest, QuizResultResponse,
    StudentDashboardResponse
)
from backend.app.lms.seed_data import hash_password

router = APIRouter(prefix="/api/lms", tags=["CyberShield LMS"])


# ---------------------------------------------------------------------
# AUTHENTICATION & USER PROFILE
# ---------------------------------------------------------------------

@router.post("/auth/register", response_model=UserResponse)
def register_user(payload: UserRegisterRequest, db: Session = Depends(get_db)):
    """Register a new student, teacher, or administrator account."""
    existing_user = db.query(LMSUser).filter(
        (LMSUser.username == payload.username.strip()) | 
        (LMSUser.email == payload.email.strip().lower())
    ).first()
    if existing_user:
        raise HTTPException(status_code=400, detail="Username or Email already registered.")

    new_user = LMSUser(
        username=payload.username.strip(),
        email=payload.email.strip().lower(),
        password_hash=hash_password(payload.password),
        full_name=payload.full_name.strip(),
        role=payload.role.upper() if payload.role else "STUDENT",
        avatar_url=f"https://api.dicebear.com/7.x/bottts/svg?seed={payload.username.strip()}"
    )
    db.add(new_user)
    db.commit()
    db.refresh(new_user)
    return new_user


@router.post("/auth/login")
def login_user(payload: UserLoginRequest, db: Session = Depends(get_db)):
    """Authenticate user with username or email and return session profile."""
    identifier = payload.username_or_email.strip().lower()
    user = db.query(LMSUser).filter(
        (LMSUser.username == payload.username_or_email.strip()) | 
        (LMSUser.email == identifier)
    ).first()

    if not user or user.password_hash != hash_password(payload.password):
        raise HTTPException(status_code=401, detail="Invalid username/email or password.")

    user.last_login = datetime.utcnow()
    db.commit()

    return {
        "success": True,
        "token": f"cybershield_token_{user.id}_{user.username}",
        "user": {
            "id": user.id,
            "username": user.username,
            "email": user.email,
            "full_name": user.full_name,
            "role": user.role,
            "avatar_url": user.avatar_url
        }
    }


@router.get("/auth/me", response_model=UserResponse)
def get_current_profile(user_id: Optional[int] = Query(None), db: Session = Depends(get_db)):
    """Retrieve current user profile."""
    target_id = user_id or 1  # Default to demo student if not specified
    user = db.query(LMSUser).filter(LMSUser.id == target_id).first()
    if not user:
        raise HTTPException(status_code=404, detail="User not found.")
    return user


# ---------------------------------------------------------------------
# COURSES CATALOGUE & DETAILS
# ---------------------------------------------------------------------

@router.get("/courses", response_model=List[CourseResponse])
def list_courses(
    category: Optional[str] = Query(None),
    search: Optional[str] = Query(None),
    difficulty: Optional[str] = Query(None),
    db: Session = Depends(get_db)
):
    """Browse course catalogue with optional category, search, and difficulty filters."""
    query = db.query(LMSCourse)
    if category and category != "ALL":
        query = query.filter(LMSCourse.category == category)
    if difficulty and difficulty != "ALL":
        query = query.filter(LMSCourse.difficulty == difficulty)
    if search:
        s = f"%{search.strip()}%"
        query = query.filter((LMSCourse.title.ilike(s)) | (LMSCourse.description.ilike(s)))

    courses = query.order_by(desc(LMSCourse.enrolled_count)).all()

    result = []
    for c in courses:
        l_count = db.query(LMSLesson).filter(LMSLesson.course_id == c.id).count()
        result.append(CourseResponse(
            id=c.id,
            title=c.title,
            description=c.description,
            category=c.category,
            instructor_name=c.instructor_name,
            thumbnail_url=c.thumbnail_url,
            difficulty=c.difficulty,
            duration_hours=c.duration_hours,
            enrolled_count=c.enrolled_count,
            lessons_count=l_count,
            created_at=c.created_at
        ))
    return result


@router.get("/courses/{course_id}", response_model=CourseDetailResponse)
def get_course_details(course_id: int, user_id: Optional[int] = Query(1), db: Session = Depends(get_db)):
    """Fetch complete course details including lessons, quizzes, and enrollment status."""
    course = db.query(LMSCourse).filter(LMSCourse.id == course_id).first()
    if not course:
        raise HTTPException(status_code=404, detail="Course not found.")

    lessons = db.query(LMSLesson).filter(LMSLesson.course_id == course_id).order_by(LMSLesson.order_index).all()
    quizzes = db.query(LMSQuiz).filter(LMSQuiz.course_id == course_id).all()

    enrollment = db.query(LMSEnrollment).filter(
        LMSEnrollment.course_id == course_id,
        LMSEnrollment.user_id == user_id
    ).first()

    return CourseDetailResponse(
        id=course.id,
        title=course.title,
        description=course.description,
        category=course.category,
        instructor_name=course.instructor_name,
        thumbnail_url=course.thumbnail_url,
        difficulty=course.difficulty,
        duration_hours=course.duration_hours,
        enrolled_count=course.enrolled_count,
        lessons_count=len(lessons),
        created_at=course.created_at,
        lessons=[LessonResponse(
            id=l.id,
            course_id=l.course_id,
            title=l.title,
            content=l.content,
            video_url=l.video_url,
            order_index=l.order_index,
            duration_minutes=l.duration_minutes
        ) for l in lessons],
        quizzes=[QuizQuestionResponse(
            id=q.id,
            question=q.question,
            option_a=q.option_a,
            option_b=q.option_b,
            option_c=q.option_c,
            option_d=q.option_d
        ) for q in quizzes],
        is_enrolled=enrollment is not None,
        progress_percent=enrollment.progress_percent if enrollment else 0.0
    )


@router.post("/courses/{course_id}/enroll")
def enroll_course(course_id: int, user_id: Optional[int] = Query(1), db: Session = Depends(get_db)):
    """Enroll the current student into a course."""
    course = db.query(LMSCourse).filter(LMSCourse.id == course_id).first()
    if not course:
        raise HTTPException(status_code=404, detail="Course not found.")

    existing = db.query(LMSEnrollment).filter(
        LMSEnrollment.course_id == course_id,
        LMSEnrollment.user_id == user_id
    ).first()
    if existing:
        return {"success": True, "message": "Already enrolled.", "progress_percent": existing.progress_percent}

    enrollment = LMSEnrollment(
        user_id=user_id,
        course_id=course_id,
        progress_percent=10.0
    )
    course.enrolled_count += 1
    db.add(enrollment)
    db.commit()
    return {"success": True, "message": f"Successfully enrolled in '{course.title}'!", "progress_percent": 10.0}


@router.post("/courses/{course_id}/lessons/{lesson_id}/complete")
def complete_lesson(course_id: int, lesson_id: int, user_id: Optional[int] = Query(1), db: Session = Depends(get_db)):
    """Mark a lesson as completed and advance student course progress."""
    enrollment = db.query(LMSEnrollment).filter(
        LMSEnrollment.course_id == course_id,
        LMSEnrollment.user_id == user_id
    ).first()

    total_lessons = db.query(LMSLesson).filter(LMSLesson.course_id == course_id).count() or 1
    if not enrollment:
        enrollment = LMSEnrollment(user_id=user_id, course_id=course_id, progress_percent=0.0)
        db.add(enrollment)

    # Advance progress
    increment = 100.0 / total_lessons
    new_progress = min(100.0, enrollment.progress_percent + increment)
    enrollment.progress_percent = round(new_progress, 1)
    if enrollment.progress_percent >= 100.0:
        enrollment.is_completed = True
        enrollment.completed_at = datetime.utcnow()

    db.commit()
    return {
        "success": True,
        "message": f"Lesson #{lesson_id} marked as completed.",
        "progress_percent": enrollment.progress_percent,
        "is_completed": enrollment.is_completed
    }


# ---------------------------------------------------------------------
# QUIZZES & ASSESSMENTS
# ---------------------------------------------------------------------

@router.post("/courses/{course_id}/quizzes/submit", response_model=QuizResultResponse)
def submit_quiz_assessment(
    course_id: int, 
    payload: QuizSubmissionRequest, 
    user_id: Optional[int] = Query(1), 
    db: Session = Depends(get_db)
):
    """Submit multiple-choice quiz answers, calculate score, and return detailed feedback."""
    quizzes = db.query(LMSQuiz).filter(LMSQuiz.course_id == course_id).all()
    if not quizzes:
        raise HTTPException(status_code=404, detail="No quizzes found for this course.")

    quiz_map = {q.id: q for q in quizzes}
    correct_count = 0
    detailed_results = []

    for item in payload.answers:
        q = quiz_map.get(item.question_id)
        if q:
            is_correct = item.selected_option.upper().strip() == q.correct_option.upper().strip()
            if is_correct:
                correct_count += 1
            detailed_results.append({
                "question_id": q.id,
                "question": q.question,
                "selected_option": item.selected_option.upper(),
                "correct_option": q.correct_option,
                "is_correct": is_correct,
                "explanation": q.explanation
            })

    total_q = len(quizzes)
    score_pct = round((correct_count / total_q) * 100, 1)
    passed = score_pct >= 60.0

    # Save Attempt
    attempt = LMSQuizAttempt(
        user_id=user_id,
        course_id=course_id,
        score=correct_count,
        total_questions=total_q,
        percentage=score_pct,
        passed=passed
    )
    db.add(attempt)

    # If passed, advance course progress to 100%
    enrollment = db.query(LMSEnrollment).filter(
        LMSEnrollment.course_id == course_id,
        LMSEnrollment.user_id == user_id
    ).first()
    if enrollment and passed:
        enrollment.progress_percent = 100.0
        enrollment.is_completed = True
        enrollment.completed_at = datetime.utcnow()

    db.commit()

    feedback = "Congratulations! You passed the assessment with honors." if passed else "Assessment score below 60%. Review the lecture notes and try again."

    return QuizResultResponse(
        score=correct_count,
        total_questions=total_q,
        percentage=score_pct,
        passed=passed,
        feedback=feedback,
        detailed_results=detailed_results
    )


# ---------------------------------------------------------------------
# STUDENT DASHBOARD
# ---------------------------------------------------------------------

@router.get("/student/dashboard", response_model=StudentDashboardResponse)
def get_student_dashboard(user_id: Optional[int] = Query(1), db: Session = Depends(get_db)):
    """Retrieve enrolled courses, learning progress, and assessment statistics for the student dashboard."""
    user = db.query(LMSUser).filter(LMSUser.id == user_id).first()
    if not user:
        user = db.query(LMSUser).first()
        if not user:
            raise HTTPException(status_code=404, detail="No student accounts found.")

    enrollments = db.query(LMSEnrollment).filter(LMSEnrollment.user_id == user.id).all()
    enrolled_courses_data = []
    completed_count = 0

    for en in enrollments:
        course = db.query(LMSCourse).filter(LMSCourse.id == en.course_id).first()
        if course:
            if en.is_completed:
                completed_count += 1
            enrolled_courses_data.append({
                "course_id": course.id,
                "title": course.title,
                "category": course.category,
                "thumbnail_url": course.thumbnail_url,
                "instructor_name": course.instructor_name,
                "progress_percent": en.progress_percent,
                "is_completed": en.is_completed,
                "enrolled_at": en.enrolled_at.isoformat() if en.enrolled_at else None
            })

    # Quiz statistics
    quiz_attempts = db.query(LMSQuizAttempt).filter(LMSQuizAttempt.user_id == user.id).all()
    avg_score = round(sum(a.percentage for a in quiz_attempts) / len(quiz_attempts), 1) if quiz_attempts else 85.0

    return StudentDashboardResponse(
        user=UserResponse(
            id=user.id,
            username=user.username,
            email=user.email,
            full_name=user.full_name,
            role=user.role,
            avatar_url=user.avatar_url,
            created_at=user.created_at
        ),
        enrolled_courses=enrolled_courses_data,
        total_enrolled=len(enrolled_courses_data),
        completed_courses=completed_count,
        average_quiz_score=avg_score,
        learning_streak_days=5
    )
