"""Pydantic schemas for CyberShield E-Learning Platform."""

from pydantic import BaseModel, EmailStr
from typing import Optional, List, Dict, Any
from datetime import datetime


class UserRegisterRequest(BaseModel):
    username: str
    email: EmailStr
    password: str
    full_name: str
    role: Optional[str] = "STUDENT"  # STUDENT, TEACHER, ADMIN


class UserLoginRequest(BaseModel):
    username_or_email: str
    password: str


class UserResponse(BaseModel):
    id: int
    username: str
    email: str
    full_name: str
    role: str
    avatar_url: Optional[str] = None
    created_at: Optional[datetime] = None


class LessonCreateRequest(BaseModel):
    title: str
    content: str
    video_url: Optional[str] = None
    order_index: Optional[int] = 1
    duration_minutes: Optional[int] = 15


class LessonResponse(BaseModel):
    id: int
    course_id: int
    title: str
    content: str
    video_url: Optional[str] = None
    order_index: int
    duration_minutes: int


class QuizQuestionResponse(BaseModel):
    id: int
    question: str
    option_a: str
    option_b: str
    option_c: str
    option_d: str
    # Note: correct_option is kept hidden from student until submission


class QuizSubmissionItem(BaseModel):
    question_id: int
    selected_option: str  # 'A', 'B', 'C', 'D'


class QuizSubmissionRequest(BaseModel):
    answers: List[QuizSubmissionItem]


class QuizResultResponse(BaseModel):
    score: int
    total_questions: int
    percentage: float
    passed: bool
    feedback: str
    detailed_results: List[Dict[str, Any]]


class CourseCreateRequest(BaseModel):
    title: str
    description: str
    category: Optional[str] = "Cybersecurity"
    instructor_name: Optional[str] = "Prof. CyberShield"
    thumbnail_url: Optional[str] = None
    difficulty: Optional[str] = "Beginner"
    duration_hours: Optional[float] = 4.5


class CourseResponse(BaseModel):
    id: int
    title: str
    description: str
    category: str
    instructor_name: str
    thumbnail_url: Optional[str] = None
    difficulty: str
    duration_hours: float
    enrolled_count: int
    lessons_count: Optional[int] = 0
    created_at: Optional[datetime] = None


class CourseDetailResponse(CourseResponse):
    lessons: List[LessonResponse] = []
    quizzes: List[QuizQuestionResponse] = []
    is_enrolled: Optional[bool] = False
    progress_percent: Optional[float] = 0.0


class StudentDashboardResponse(BaseModel):
    user: UserResponse
    enrolled_courses: List[Dict[str, Any]]
    total_enrolled: int
    completed_courses: int
    average_quiz_score: float
    learning_streak_days: int
