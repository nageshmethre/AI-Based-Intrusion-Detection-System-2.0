/**
 * API service for CyberShield E-Learning Platform (LMS)
 */

const API_BASE = '/api/lms';

export const fetchLMSCourses = async (category = '', search = '', difficulty = '') => {
  let url = `${API_BASE}/courses?`;
  if (category && category !== 'ALL') url += `&category=${encodeURIComponent(category)}`;
  if (search) url += `&search=${encodeURIComponent(search)}`;
  if (difficulty && difficulty !== 'ALL') url += `&difficulty=${encodeURIComponent(difficulty)}`;
  const res = await fetch(url);
  if (!res.ok) throw new Error('Failed to fetch LMS courses');
  return res.json();
};

export const fetchLMSCourseDetails = async (courseId, userId = 1) => {
  const res = await fetch(`${API_BASE}/courses/${courseId}?user_id=${userId}`);
  if (!res.ok) throw new Error('Failed to fetch course details');
  return res.json();
};

export const enrollLMSCourse = async (courseId, userId = 1) => {
  const res = await fetch(`${API_BASE}/courses/${courseId}/enroll?user_id=${userId}`, {
    method: 'POST',
  });
  if (!res.ok) throw new Error('Failed to enroll in course');
  return res.json();
};

export const completeLMSLesson = async (courseId, lessonId, userId = 1) => {
  const res = await fetch(`${API_BASE}/courses/${courseId}/lessons/${lessonId}/complete?user_id=${userId}`, {
    method: 'POST',
  });
  if (!res.ok) throw new Error('Failed to complete lesson');
  return res.json();
};

export const submitLMSQuiz = async (courseId, answers, userId = 1) => {
  const res = await fetch(`${API_BASE}/courses/${courseId}/quizzes/submit?user_id=${userId}`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ answers }),
  });
  if (!res.ok) throw new Error('Failed to submit quiz assessment');
  return res.json();
};

export const fetchStudentDashboard = async (userId = 1) => {
  const res = await fetch(`${API_BASE}/student/dashboard?user_id=${userId}`);
  if (!res.ok) throw new Error('Failed to fetch student dashboard');
  return res.json();
};

export const loginLMSUser = async (credentials) => {
  const res = await fetch(`${API_BASE}/auth/login`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(credentials),
  });
  if (!res.ok) {
    const err = await res.json().catch(() => ({ detail: 'Login failed' }));
    throw new Error(err.detail || 'Login failed');
  }
  return res.json();
};

export const registerLMSUser = async (userData) => {
  const res = await fetch(`${API_BASE}/auth/register`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(userData),
  });
  if (!res.ok) {
    const err = await res.json().catch(() => ({ detail: 'Registration failed' }));
    throw new Error(err.detail || 'Registration failed');
  }
  return res.json();
};
