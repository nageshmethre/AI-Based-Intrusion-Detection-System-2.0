import React, { useState, useEffect } from 'react';
import { 
  GraduationCap, 
  BookOpen, 
  PlayCircle, 
  CheckCircle, 
  Clock, 
  Award, 
  ShieldAlert, 
  Search, 
  Filter, 
  ChevronRight, 
  ArrowLeft, 
  Sparkles, 
  Check, 
  AlertTriangle, 
  ExternalLink,
  Flame,
  User,
  LogOut,
  Zap
} from 'lucide-react';
import { 
  fetchLMSCourses, 
  fetchLMSCourseDetails, 
  enrollLMSCourse, 
  completeLMSLesson, 
  submitLMSQuiz, 
  fetchStudentDashboard 
} from '../../services/lmsApi';

export default function LMSPortal({ onSwitchToSOC }) {
  const [courses, setCourses] = useState([]);
  const [selectedCourse, setSelectedCourse] = useState(null);
  const [activeLesson, setActiveLesson] = useState(null);
  const [dashboardData, setDashboardData] = useState(null);
  const [activeTab, setActiveTab] = useState('courses'); // 'courses', 'classroom', 'dashboard'
  const [categoryFilter, setCategoryFilter] = useState('ALL');
  const [searchQuery, setSearchQuery] = useState('');
  const [loading, setLoading] = useState(true);
  
  // Quiz Assessment State
  const [showQuizModal, setShowQuizModal] = useState(false);
  const [quizAnswers, setQuizAnswers] = useState({});
  const [quizResult, setQuizResult] = useState(null);
  const [submittingQuiz, setSubmittingQuiz] = useState(false);

  // Security Simulation Notification
  const [securityNotice, setSecurityNotice] = useState(null);

  const loadCourses = async () => {
    setLoading(true);
    try {
      const data = await fetchLMSCourses(categoryFilter, searchQuery);
      setCourses(data);
    } catch (e) {
      console.error(e);
    } finally {
      setLoading(false);
    }
  };

  const loadDashboard = async () => {
    try {
      const data = await fetchStudentDashboard(1);
      setDashboardData(data);
    } catch (e) {
      console.error(e);
    }
  };

  useEffect(() => {
    loadCourses();
  }, [categoryFilter]);

  const handleSearchSubmit = (e) => {
    e.preventDefault();
    loadCourses();
  };

  const handleSelectCourse = async (courseId) => {
    try {
      const details = await fetchLMSCourseDetails(courseId, 1);
      setSelectedCourse(details);
      if (details.lessons && details.lessons.length > 0) {
        setActiveLesson(details.lessons[0]);
      }
      setActiveTab('classroom');
      setQuizResult(null);
      setQuizAnswers({});
    } catch (e) {
      console.error(e);
      alert('Failed to load course details.');
    }
  };

  const handleEnroll = async (courseId) => {
    try {
      await enrollLMSCourse(courseId, 1);
      handleSelectCourse(courseId);
    } catch (e) {
      console.error(e);
      alert('Enrollment failed.');
    }
  };

  const handleCompleteLesson = async () => {
    if (!selectedCourse || !activeLesson) return;
    try {
      const res = await completeLMSLesson(selectedCourse.id, activeLesson.id, 1);
      setSelectedCourse((prev) => ({
        ...prev,
        progress_percent: res.progress_percent,
        is_completed: res.is_completed
      }));

      // Next lesson auto-advance
      const currentIndex = selectedCourse.lessons.findIndex((l) => l.id === activeLesson.id);
      if (currentIndex < selectedCourse.lessons.length - 1) {
        setActiveLesson(selectedCourse.lessons[currentIndex + 1]);
      } else {
        setShowQuizModal(true);
      }
    } catch (e) {
      console.error(e);
      alert('Failed to update lesson progress.');
    }
  };

  const handleQuizSubmit = async () => {
    if (!selectedCourse) return;
    setSubmittingQuiz(true);
    try {
      const answersPayload = Object.entries(quizAnswers).map(([qId, opt]) => ({
        question_id: Number(qId),
        selected_option: opt
      }));

      const res = await submitLMSQuiz(selectedCourse.id, answersPayload, 1);
      setQuizResult(res);
      if (res.passed) {
        setSelectedCourse((prev) => ({ ...prev, progress_percent: 100.0, is_completed: true }));
      }
    } catch (e) {
      console.error(e);
      alert('Quiz submission failed.');
    } finally {
      setSubmittingQuiz(false);
    }
  };

  // Safe In-Page Security Test Trigger (Demonstrates AI IDS Reaction)
  const triggerSecurityTest = async (type) => {
    let payload = '';
    let attackName = '';
    if (type === 'SQLI') {
      payload = "' OR '1'='1' --";
      attackName = "SQL Injection (SQLi)";
    } else if (type === 'XSS') {
      payload = "<script>alert('XSS_TEST')</script>";
      attackName = "Cross-Site Scripting (XSS)";
    } else if (type === 'PATH') {
      payload = "../../../../etc/passwd";
      attackName = "Directory Path Traversal";
    }

    try {
      // Send genuine request with the attack payload through the telemetry middleware
      await fetch(`/api/lms/courses?search=${encodeURIComponent(payload)}`);
      setSecurityNotice({
        attack: attackName,
        payload: payload,
        timestamp: new Date().toLocaleTimeString(),
        status: "INTERCEPTED_AND_LOGGED"
      });
    } catch (err) {
      console.error(err);
    }
  };

  return (
    <div className="min-h-screen bg-[#F8FAFC] text-slate-800 font-sans antialiased">
      
      {/* ========================================================= */}
      {/* 1. TOP HEADER & TELEMETRY MONITOR BAR                     */}
      {/* ========================================================= */}
      <header className="bg-white border-b border-slate-200 sticky top-0 z-30 shadow-sm">
        <div className="max-w-7xl mx-auto px-4 sm:px-6 h-16 flex items-center justify-between">
          
          {/* Brand */}
          <div className="flex items-center space-x-3 cursor-pointer" onClick={() => setActiveTab('courses')}>
            <div className="w-10 h-10 rounded-xl bg-gradient-to-tr from-blue-600 to-indigo-600 flex items-center justify-center text-white shadow-md">
              <GraduationCap className="w-5 h-5" />
            </div>
            <div>
              <div className="flex items-center space-x-2">
                <span className="font-extrabold text-base tracking-tight text-slate-900">CyberShield</span>
                <span className="text-xs font-bold text-blue-600 uppercase tracking-wider font-mono">Academy</span>
              </div>
              <p className="text-[11px] text-slate-500 font-medium">E-Learning Security Platform</p>
            </div>
          </div>

          {/* Navigation Links */}
          <nav className="hidden md:flex items-center space-x-1">
            <button
              onClick={() => setActiveTab('courses')}
              className={`px-3 py-1.5 rounded-lg text-xs font-bold transition-colors cursor-pointer ${
                activeTab === 'courses' ? 'bg-blue-50 text-blue-700' : 'text-slate-600 hover:text-slate-900'
              }`}
            >
              Course Catalogue
            </button>
            <button
              onClick={() => {
                setActiveTab('dashboard');
                loadDashboard();
              }}
              className={`px-3 py-1.5 rounded-lg text-xs font-bold transition-colors cursor-pointer ${
                activeTab === 'dashboard' ? 'bg-blue-50 text-blue-700' : 'text-slate-600 hover:text-slate-900'
              }`}
            >
              My Dashboard
            </button>
          </nav>

          {/* User Profile & SOC Switcher Button */}
          <div className="flex items-center space-x-3">
            {/* Live Security Guard Pill */}
            <div 
              onClick={onSwitchToSOC}
              className="hidden lg:flex items-center space-x-1.5 px-3 py-1 rounded-full bg-emerald-50 border border-emerald-300/60 text-emerald-800 text-[11px] font-mono font-bold cursor-pointer hover:bg-emerald-100 transition-colors shadow-sm"
              title="Click to open the Real-Time SOC Command Center"
            >
              <span className="w-2 h-2 rounded-full bg-emerald-500 animate-pulse"></span>
              <span>AI IDS Active (Monitored)</span>
            </div>

            {/* Switch to Dark SOC Dashboard */}
            <button
              onClick={onSwitchToSOC}
              className="flex items-center space-x-2 px-3.5 py-1.5 bg-slate-900 hover:bg-slate-800 text-white rounded-xl text-xs font-bold shadow-md transition-all cursor-pointer border border-slate-700"
            >
              <Zap className="w-3.5 h-3.5 text-cyan-400 fill-cyan-400" />
              <span>Open SOC Defender</span>
            </button>

            {/* Student Avatar */}
            <div className="flex items-center space-x-2 pl-2 border-l border-slate-200">
              <img
                src="https://images.unsplash.com/photo-1534528741775-53994a69daeb?auto=format&fit=crop&w=80&q=80"
                alt="Student"
                className="w-8 h-8 rounded-full border border-slate-300 object-cover"
              />
              <span className="hidden sm:inline text-xs font-bold text-slate-700">Alex M.</span>
            </div>
          </div>
        </div>

        {/* SECURITY NOTICE TOAST (Shows when an attack test is launched) */}
        {securityNotice && (
          <div className="bg-gradient-to-r from-red-600 to-rose-700 text-white px-4 py-2 text-xs flex items-center justify-between shadow-inner animate-in slide-in-from-top duration-300">
            <div className="flex items-center space-x-2 font-mono">
              <ShieldAlert className="w-4 h-4 text-amber-300 animate-bounce" />
              <span className="font-bold">CYBERSHIELD AI INTERCEPTED:</span>
              <span>{securityNotice.attack} test payload recorded & quarantined in background!</span>
            </div>
            <div className="flex items-center space-x-2">
              <button
                onClick={onSwitchToSOC}
                className="underline font-bold text-amber-200 hover:text-white cursor-pointer"
              >
                View Incident on SOC Feed &rarr;
              </button>
              <button onClick={() => setSecurityNotice(null)} className="ml-2 text-white/80 hover:text-white">✕</button>
            </div>
          </div>
        )}
      </header>

      {/* ========================================================= */}
      {/* 2. SECURITY TEST LAUNCHER STRIP (Directly inside LMS)    */}
      {/* ========================================================= */}
      <div className="bg-slate-100 border-b border-slate-200 py-2.5 px-4 text-xs font-mono">
        <div className="max-w-7xl mx-auto flex flex-col sm:flex-row sm:items-center justify-between gap-2">
          <div className="flex items-center space-x-2 text-slate-600">
            <Sparkles className="w-3.5 h-3.5 text-blue-600" />
            <span className="font-bold text-slate-800">Academic Demo Testbed:</span>
            <span>Test LMS injection vectors to verify AI-based Intrusion Detection:</span>
          </div>
          <div className="flex items-center space-x-2">
            <button
              onClick={() => triggerSecurityTest('SQLI')}
              className="px-2.5 py-1 rounded bg-white hover:bg-rose-50 border border-slate-300 hover:border-rose-400 text-slate-700 hover:text-rose-600 font-bold transition-all shadow-2xs cursor-pointer"
            >
              Inject SQLi (' OR '1'='1')
            </button>
            <button
              onClick={() => triggerSecurityTest('XSS')}
              className="px-2.5 py-1 rounded bg-white hover:bg-amber-50 border border-slate-300 hover:border-amber-400 text-slate-700 hover:text-amber-600 font-bold transition-all shadow-2xs cursor-pointer"
            >
              Inject XSS (&lt;script&gt;)
            </button>
            <button
              onClick={() => triggerSecurityTest('PATH')}
              className="px-2.5 py-1 rounded bg-white hover:bg-purple-50 border border-slate-300 hover:border-purple-400 text-slate-700 hover:text-purple-600 font-bold transition-all shadow-2xs cursor-pointer"
            >
              Path Traversal (../../)
            </button>
          </div>
        </div>
      </div>

      {/* ========================================================= */}
      {/* 3. MAIN WORKSPACE CONTENT                                 */}
      {/* ========================================================= */}
      <main className="max-w-7xl mx-auto px-4 sm:px-6 py-6">

        {/* ------------------------------------------------------- */}
        {/* VIEW A: COURSE CATALOGUE                                */}
        {/* ------------------------------------------------------- */}
        {activeTab === 'courses' && (
          <div className="space-y-6">
            
            {/* Hero Banner */}
            <div className="bg-gradient-to-r from-blue-700 via-indigo-700 to-slate-900 rounded-3xl p-6 sm:p-8 text-white shadow-xl relative overflow-hidden">
              <div className="max-w-2xl space-y-3 relative z-10">
                <span className="px-3 py-1 rounded-full text-xs font-bold bg-white/20 text-white backdrop-blur-sm font-mono inline-block">
                  CyberShield Educational Core &bull; Fall 2026
                </span>
                <h1 className="text-2xl sm:text-4xl font-extrabold tracking-tight leading-tight">
                  Next-Gen Cybersecurity & Machine Learning Curriculum
                </h1>
                <p className="text-sm text-blue-100 leading-relaxed">
                  Learn ethical hacking, SOC operations, and AI-driven intrusion detection directly on a live-monitored web application.
                </p>
                <div className="pt-2 flex items-center space-x-3 text-xs font-mono text-blue-200">
                  <span>4 Specialized Modules</span>
                  <span>&bull;</span>
                  <span>Interactive Video Lectures</span>
                  <span>&bull;</span>
                  <span>Self-Grading Quizzes</span>
                </div>
              </div>
            </div>

            {/* Filters & Search */}
            <div className="flex flex-col sm:flex-row items-center justify-between gap-3 pt-2">
              {/* Category Pills */}
              <div className="flex items-center space-x-2 overflow-x-auto w-full sm:w-auto pb-1">
                {['ALL', 'Offensive Security', 'Defensive Security', 'Application Security', 'AI in Cybersecurity'].map((cat) => (
                  <button
                    key={cat}
                    onClick={() => setCategoryFilter(cat)}
                    className={`px-3 py-1.5 rounded-full text-xs font-bold whitespace-nowrap transition-all cursor-pointer ${
                      categoryFilter === cat
                        ? 'bg-blue-600 text-white shadow-sm'
                        : 'bg-white text-slate-600 hover:bg-slate-100 border border-slate-200'
                    }`}
                  >
                    {cat === 'ALL' ? 'All Subjects' : cat}
                  </button>
                ))}
              </div>

              {/* Search Bar */}
              <form onSubmit={handleSearchSubmit} className="relative w-full sm:w-72">
                <Search className="w-4 h-4 text-slate-400 absolute left-3 top-2.5" />
                <input
                  type="text"
                  placeholder="Search courses, lessons..."
                  value={searchQuery}
                  onChange={(e) => setSearchQuery(e.target.value)}
                  className="w-full bg-white border border-slate-200 rounded-xl pl-9 pr-3 py-1.5 text-xs text-slate-800 placeholder-slate-400 focus:outline-none focus:border-blue-500 shadow-2xs"
                />
              </form>
            </div>

            {/* Course Cards Grid */}
            <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-5">
              {courses.map((course) => (
                <div 
                  key={course.id}
                  className="bg-white rounded-2xl border border-slate-200 shadow-sm hover:shadow-md transition-all flex flex-col justify-between overflow-hidden group"
                >
                  <div>
                    <div className="h-40 w-full overflow-hidden relative">
                      <img
                        src={course.thumbnail_url || 'https://images.unsplash.com/photo-1550751827-4bd374c3f58b?auto=format&fit=crop&w=600&q=80'}
                        alt={course.title}
                        className="w-full h-full object-cover group-hover:scale-105 transition-transform duration-300"
                      />
                      <span className="absolute top-2.5 left-2.5 px-2 py-0.5 rounded-md text-[10px] font-bold uppercase font-mono bg-slate-900/80 text-white backdrop-blur">
                        {course.difficulty}
                      </span>
                    </div>

                    <div className="p-4 space-y-2">
                      <span className="text-[10px] font-bold text-blue-600 uppercase tracking-wider font-mono">
                        {course.category}
                      </span>
                      <h3 className="text-sm font-bold text-slate-900 line-clamp-2 leading-snug group-hover:text-blue-600 transition-colors">
                        {course.title}
                      </h3>
                      <p className="text-xs text-slate-500 line-clamp-2 leading-relaxed">
                        {course.description}
                      </p>
                    </div>
                  </div>

                  <div className="p-4 pt-0 border-t border-slate-100 mt-2 space-y-3">
                    <div className="flex items-center justify-between text-[11px] font-mono text-slate-500 pt-2">
                      <span className="flex items-center">
                        <Clock className="w-3.5 h-3.5 mr-1 text-slate-400" />
                        {course.duration_hours}h
                      </span>
                      <span>{course.enrolled_count} Students</span>
                    </div>

                    <button
                      onClick={() => handleEnroll(course.id)}
                      className="w-full py-2 bg-blue-600 hover:bg-blue-700 text-white rounded-xl text-xs font-bold transition-all cursor-pointer shadow-sm flex items-center justify-center space-x-1"
                    >
                      <span>Start Learning</span>
                      <ChevronRight className="w-3.5 h-3.5" />
                    </button>
                  </div>
                </div>
              ))}
            </div>

          </div>
        )}

        {/* ------------------------------------------------------- */}
        {/* VIEW B: CLASSROOM & LECTURE VIEWER                      */}
        {/* ------------------------------------------------------- */}
        {activeTab === 'classroom' && selectedCourse && (
          <div className="space-y-4">
            
            {/* Breadcrumb Header */}
            <div className="flex items-center justify-between pb-2 border-b border-slate-200">
              <button
                onClick={() => setActiveTab('courses')}
                className="flex items-center space-x-1.5 text-xs font-bold text-slate-600 hover:text-blue-600 transition-colors cursor-pointer"
              >
                <ArrowLeft className="w-4 h-4" />
                <span>Back to All Courses</span>
              </button>

              <div className="flex items-center space-x-3">
                <span className="text-xs text-slate-500 font-mono">
                  Course Progress: <strong className="text-blue-600">{selectedCourse.progress_percent}%</strong>
                </span>
                <div className="w-32 bg-slate-200 h-2 rounded-full overflow-hidden">
                  <div
                    className="bg-blue-600 h-full rounded-full transition-all duration-300"
                    style={{ width: `${selectedCourse.progress_percent}%` }}
                  />
                </div>
              </div>
            </div>

            {/* Course Title */}
            <div>
              <span className="text-[10px] font-bold text-blue-600 uppercase font-mono tracking-wider">
                {selectedCourse.category} &bull; Instructor: {selectedCourse.instructor_name}
              </span>
              <h2 className="text-xl sm:text-2xl font-black text-slate-900 mt-0.5">
                {selectedCourse.title}
              </h2>
            </div>

            {/* Classroom Two-Column Split */}
            <div className="grid grid-cols-1 lg:grid-cols-12 gap-5 items-start">
              
              {/* LEFT COLUMN: LESSON SYLLABUS LIST (4 Cols) */}
              <div className="lg:col-span-4 bg-white border border-slate-200 rounded-2xl p-4 shadow-sm space-y-3">
                <div className="flex items-center justify-between pb-2 border-b border-slate-100">
                  <h3 className="text-xs font-bold text-slate-900 uppercase tracking-wider font-mono">
                    Course Syllabus ({selectedCourse.lessons?.length} Modules)
                  </h3>
                  <span className="text-[10px] text-slate-500 font-mono">Self-Paced</span>
                </div>

                <div className="space-y-2">
                  {selectedCourse.lessons?.map((lesson, idx) => {
                    const isActive = activeLesson?.id === lesson.id;
                    return (
                      <div
                        key={lesson.id}
                        onClick={() => setActiveLesson(lesson)}
                        className={`p-3 rounded-xl border transition-all cursor-pointer select-none ${
                          isActive
                            ? 'bg-blue-50 border-blue-500 shadow-sm'
                            : 'bg-white hover:bg-slate-50 border-slate-200'
                        }`}
                      >
                        <div className="flex items-start justify-between">
                          <span className={`text-[10px] font-bold font-mono uppercase ${isActive ? 'text-blue-600' : 'text-slate-400'}`}>
                            Module {idx + 1}
                          </span>
                          <span className="text-[10px] text-slate-400 font-mono flex items-center">
                            <Clock className="w-3 h-3 mr-1" />
                            {lesson.duration_minutes}m
                          </span>
                        </div>
                        <h4 className="text-xs font-bold text-slate-800 mt-1 line-clamp-2">
                          {lesson.title}
                        </h4>
                      </div>
                    );
                  })}
                </div>

                {/* Take Quiz Assessment Button */}
                <button
                  onClick={() => setShowQuizModal(true)}
                  className="w-full mt-3 py-2.5 bg-gradient-to-r from-indigo-600 to-blue-600 hover:from-indigo-700 hover:to-blue-700 text-white rounded-xl text-xs font-bold tracking-wide transition-all shadow-sm flex items-center justify-center space-x-1.5 cursor-pointer"
                >
                  <Award className="w-4 h-4 text-amber-300" />
                  <span>Take Knowledge Assessment Quiz</span>
                </button>
              </div>

              {/* RIGHT COLUMN: VIDEO PLAYER & LECTURE NOTES (8 Cols) */}
              <div className="lg:col-span-8 space-y-4">
                
                {/* Embedded Video Lecture Container */}
                <div className="bg-slate-900 rounded-2xl overflow-hidden aspect-video shadow-md relative border border-slate-800">
                  {activeLesson?.video_url ? (
                    <iframe
                      src={activeLesson.video_url}
                      title={activeLesson.title}
                      className="w-full h-full border-0"
                      allow="accelerometer; autoplay; clipboard-write; encrypted-media; gyroscope; picture-in-picture"
                      allowFullScreen
                    />
                  ) : (
                    <div className="w-full h-full flex flex-col items-center justify-center text-slate-400 space-y-2">
                      <PlayCircle className="w-12 h-12 text-blue-500" />
                      <span className="text-xs font-mono">Simulated Interactive Video Stream</span>
                    </div>
                  )}
                </div>

                {/* Lecture Notes & Markdown Content */}
                <div className="bg-white border border-slate-200 rounded-2xl p-5 shadow-sm space-y-4">
                  <div className="flex items-center justify-between pb-3 border-b border-slate-100">
                    <h3 className="text-base font-bold text-slate-900">
                      {activeLesson?.title}
                    </h3>
                    <button
                      onClick={handleCompleteLesson}
                      className="flex items-center space-x-1.5 px-3 py-1.5 bg-emerald-600 hover:bg-emerald-700 text-white rounded-xl text-xs font-bold transition-all shadow-sm cursor-pointer"
                    >
                      <CheckCircle className="w-3.5 h-3.5" />
                      <span>Mark Complete & Next</span>
                    </button>
                  </div>

                  <div className="text-xs text-slate-700 leading-relaxed space-y-3 font-normal">
                    <p className="text-slate-600">
                      {activeLesson?.content}
                    </p>

                    <div className="p-3.5 bg-slate-50 border border-slate-200 rounded-xl space-y-2">
                      <span className="font-bold text-slate-900 block text-xs">
                        🛡️ Monitored Academic Practice Environment
                      </span>
                      <p className="text-[11px] text-slate-600">
                        All student activities within this classroom are analyzed in real time by the <strong>CyberShield AI IDS engine</strong>. Requests to view lessons, query endpoints, and submit quiz answers are evaluated against known attack signatures and Isolation Forest anomaly baselines.
                      </p>
                    </div>
                  </div>
                </div>

              </div>

            </div>

          </div>
        )}

        {/* ------------------------------------------------------- */}
        {/* VIEW C: STUDENT DASHBOARD                               */}
        {/* ------------------------------------------------------- */}
        {activeTab === 'dashboard' && dashboardData && (
          <div className="space-y-6">
            
            {/* Header Profile Summary */}
            <div className="bg-white border border-slate-200 rounded-2xl p-6 shadow-sm flex flex-col sm:flex-row items-center justify-between gap-4">
              <div className="flex items-center space-x-4">
                <img
                  src={dashboardData.user.avatar_url || 'https://images.unsplash.com/photo-1534528741775-53994a69daeb?auto=format&fit=crop&w=150&q=80'}
                  alt="Profile"
                  className="w-14 h-14 rounded-2xl border-2 border-blue-500 shadow-sm object-cover"
                />
                <div>
                  <h2 className="text-lg font-black text-slate-900">{dashboardData.user.full_name}</h2>
                  <p className="text-xs text-slate-500 font-mono">
                    {dashboardData.user.email} &bull; Role: <strong className="text-blue-600">{dashboardData.user.role}</strong>
                  </p>
                </div>
              </div>

              {/* 4 Quick Stat Pills */}
              <div className="grid grid-cols-2 sm:grid-cols-4 gap-3 w-full sm:w-auto font-mono text-center">
                <div className="bg-slate-50 p-2.5 rounded-xl border border-slate-200">
                  <span className="text-[10px] text-slate-400 block uppercase">Enrolled</span>
                  <span className="text-base font-black text-slate-900">{dashboardData.total_enrolled}</span>
                </div>
                <div className="bg-slate-50 p-2.5 rounded-xl border border-slate-200">
                  <span className="text-[10px] text-slate-400 block uppercase">Completed</span>
                  <span className="text-base font-black text-emerald-600">{dashboardData.completed_courses}</span>
                </div>
                <div className="bg-slate-50 p-2.5 rounded-xl border border-slate-200">
                  <span className="text-[10px] text-slate-400 block uppercase">Avg Quiz</span>
                  <span className="text-base font-black text-blue-600">{dashboardData.average_quiz_score}%</span>
                </div>
                <div className="bg-slate-50 p-2.5 rounded-xl border border-slate-200">
                  <span className="text-[10px] text-slate-400 block uppercase">Streak</span>
                  <span className="text-base font-black text-amber-500">{dashboardData.learning_streak_days} Days</span>
                </div>
              </div>
            </div>

            {/* Enrolled Courses Progress Grid */}
            <div className="space-y-3">
              <h3 className="text-sm font-bold text-slate-900 uppercase font-mono tracking-wider">
                My Learning Progress
              </h3>

              <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                {dashboardData.enrolled_courses.map((c) => (
                  <div key={c.course_id} className="bg-white border border-slate-200 rounded-2xl p-4 shadow-sm flex items-center justify-between gap-4">
                    <div className="space-y-1.5 flex-1">
                      <span className="text-[10px] font-bold text-blue-600 uppercase font-mono">
                        {c.category}
                      </span>
                      <h4 className="text-xs font-bold text-slate-900 line-clamp-1">{c.title}</h4>
                      <div className="w-full bg-slate-100 h-2 rounded-full overflow-hidden">
                        <div
                          className="bg-blue-600 h-full rounded-full"
                          style={{ width: `${c.progress_percent}%` }}
                        />
                      </div>
                      <div className="text-[10px] font-mono text-slate-400 flex items-center justify-between">
                        <span>{c.progress_percent}% Completed</span>
                        <span>{c.is_completed ? '✓ Certified' : 'In Progress'}</span>
                      </div>
                    </div>

                    <button
                      onClick={() => handleSelectCourse(c.course_id)}
                      className="px-3 py-1.5 bg-blue-50 hover:bg-blue-100 text-blue-700 rounded-xl text-xs font-bold transition-colors cursor-pointer"
                    >
                      Resume
                    </button>
                  </div>
                ))}
              </div>
            </div>

          </div>
        )}

      </main>

      {/* ========================================================= */}
      {/* 4. INTERACTIVE QUIZ ASSESSMENT MODAL                      */}
      {/* ========================================================= */}
      {showQuizModal && selectedCourse && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/60 backdrop-blur-xs p-4 animate-in fade-in duration-200">
          <div className="bg-white rounded-2xl max-w-2xl w-full max-h-[85vh] overflow-y-auto p-6 shadow-2xl space-y-5">
            
            <div className="flex items-start justify-between pb-3 border-b border-slate-100">
              <div>
                <span className="text-[10px] font-bold text-blue-600 uppercase font-mono tracking-wider">
                  Self-Grading Assessment
                </span>
                <h3 className="text-base font-bold text-slate-900 mt-0.5">
                  Knowledge Check: {selectedCourse.title}
                </h3>
              </div>
              <button
                onClick={() => setShowQuizModal(false)}
                className="text-slate-400 hover:text-slate-700 p-1 text-base cursor-pointer"
              >
                ✕
              </button>
            </div>

            {/* Questions List */}
            {!quizResult ? (
              <div className="space-y-4">
                {selectedCourse.quizzes?.map((q, idx) => (
                  <div key={q.id} className="p-3.5 bg-slate-50 border border-slate-200 rounded-xl space-y-2">
                    <p className="text-xs font-bold text-slate-900">
                      Q{idx + 1}. {q.question}
                    </p>
                    <div className="space-y-1.5 pt-1">
                      {[
                        { key: 'A', text: q.option_a },
                        { key: 'B', text: q.option_b },
                        { key: 'C', text: q.option_c },
                        { key: 'D', text: q.option_d },
                      ].map((opt) => (
                        <label
                          key={opt.key}
                          className={`flex items-center space-x-2.5 p-2 rounded-lg border text-xs cursor-pointer transition-all ${
                            quizAnswers[q.id] === opt.key
                              ? 'bg-blue-50 border-blue-500 text-blue-900 font-bold'
                              : 'bg-white border-slate-200 text-slate-700 hover:bg-slate-100'
                          }`}
                        >
                          <input
                            type="radio"
                            name={`q_${q.id}`}
                            value={opt.key}
                            checked={quizAnswers[q.id] === opt.key}
                            onChange={() => setQuizAnswers({ ...quizAnswers, [q.id]: opt.key })}
                            className="text-blue-600 focus:ring-blue-500"
                          />
                          <span>{opt.key}. {opt.text}</span>
                        </label>
                      ))}
                    </div>
                  </div>
                ))}

                <button
                  onClick={handleQuizSubmit}
                  disabled={submittingQuiz || Object.keys(quizAnswers).length === 0}
                  className="w-full py-2.5 bg-blue-600 hover:bg-blue-700 text-white rounded-xl text-xs font-bold transition-all cursor-pointer shadow-sm disabled:bg-slate-300"
                >
                  {submittingQuiz ? 'Grading Responses...' : 'Submit Answers & Calculate Score'}
                </button>
              </div>
            ) : (
              /* Quiz Result Feedback */
              <div className="space-y-4 text-center py-2">
                <div className={`w-14 h-14 mx-auto rounded-full flex items-center justify-center ${
                  quizResult.passed ? 'bg-emerald-100 text-emerald-600' : 'bg-rose-100 text-rose-600'
                }`}>
                  {quizResult.passed ? <CheckCircle className="w-8 h-8" /> : <AlertTriangle className="w-8 h-8" />}
                </div>

                <div>
                  <h4 className="text-xl font-black text-slate-900">
                    {quizResult.passed ? 'Assessment Passed!' : 'Review Recommended'}
                  </h4>
                  <div className="text-2xl font-black text-blue-600 font-mono mt-1">
                    {quizResult.percentage}%
                  </div>
                  <p className="text-xs text-slate-600 mt-1 max-w-md mx-auto">
                    {quizResult.feedback}
                  </p>
                </div>

                <div className="space-y-2 text-left pt-2 border-t border-slate-100">
                  {quizResult.detailed_results?.map((res, idx) => (
                    <div key={idx} className={`p-2.5 rounded-lg border text-xs ${
                      res.is_correct ? 'bg-emerald-50 border-emerald-200 text-emerald-900' : 'bg-rose-50 border-rose-200 text-rose-900'
                    }`}>
                      <div className="font-bold flex items-center justify-between">
                        <span>Q{idx + 1}: {res.is_correct ? '✓ Correct' : '✕ Incorrect'}</span>
                        <span>Correct Answer: ({res.correct_option})</span>
                      </div>
                      <p className="text-[11px] mt-1 text-slate-700">{res.explanation}</p>
                    </div>
                  ))}
                </div>

                <button
                  onClick={() => {
                    setShowQuizModal(false);
                    setQuizResult(null);
                  }}
                  className="w-full py-2 bg-slate-900 hover:bg-slate-800 text-white rounded-xl text-xs font-bold transition-all cursor-pointer"
                >
                  Close & Continue
                </button>
              </div>
            )}

          </div>
        </div>
      )}

    </div>
  );
}
