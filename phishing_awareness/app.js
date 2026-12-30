(() => {
  const sections = [
    { id: "overview", title: "Module 1: What is Phishing?" },
    { id: "spot-threats", title: "Module 2: Spotting Emails & Fake Sites" },
    { id: "social-eng", title: "Module 3: Social Engineering Tactics" },
    { id: "defense", title: "Module 4: Practical Security Tips" },
    { id: "case-studies", title: "Module 5: Real-Life Case Studies" },
    { id: "quiz", title: "Module 6: Knowledge Check Quiz" },
  ];

  const visited = new Set(["overview"]);
  const navItems = document.querySelectorAll(".nav-item");
  const moduleSections = document.querySelectorAll(".module-section");
  const topbarTitle = document.getElementById("topbar-title");
  const progressFill = document.getElementById("progress-fill");
  const progressPercent = document.getElementById("progress-percent");
  const progressTrack = document.querySelector(".progress-track");
  const sidebar = document.querySelector(".sidebar");

  function updateProgress() {
    const pct = Math.round((visited.size / sections.length) * 100);
    progressFill.style.width = `${pct}%`;
    progressPercent.textContent = `${pct}%`;
    progressTrack.setAttribute("aria-valuenow", String(pct));
  }

  function showSection(sectionId) {
    visited.add(sectionId);
    moduleSections.forEach((sec) => {
      sec.classList.toggle("active", sec.id === `section-${sectionId}`);
    });
    navItems.forEach((btn) => {
      const id = btn.dataset.section;
      btn.classList.toggle("active", id === sectionId);
      if (visited.has(id)) btn.classList.add("visited");
    });
    const meta = sections.find((s) => s.id === sectionId);
    if (meta) topbarTitle.textContent = meta.title;
    updateProgress();
    sidebar.classList.remove("open");
    window.scrollTo({ top: 0, behavior: "smooth" });
  }

  navItems.forEach((btn) => {
    btn.addEventListener("click", () => showSection(btn.dataset.section));
  });

  document.querySelectorAll(".next-btn").forEach((btn) => {
    btn.addEventListener("click", () => showSection(btn.dataset.next));
  });

  document.querySelectorAll(".prev-btn").forEach((btn) => {
    btn.addEventListener("click", () => showSection(btn.dataset.prev));
  });

  document.getElementById("mobile-menu-btn").addEventListener("click", () => {
    sidebar.classList.toggle("open");
  });

  // Module 2: Interactive Email Inspector
  const clueExplanations = {
    sender:
      "🚨 Spoofed Lookalike Domain: 'micros0ft-verify-account.com' uses a zero ('0') instead of 'o' and is NOT an official Microsoft domain (microsoft.com).",
    urgency:
      "⏰ Artificial Urgency: Attackers use 2-hour countdowns and threats of permanent suspension to make you panic and skip verification.",
    greeting:
      "👤 Generic Greeting: Legitimate IT teams or banks usually address you by name rather than 'Dear Valued User'.",
    link:
      "🔗 Deceptive Subdomain Link: 'login.microsoftonline.com.auth-check.ru' actually belongs to 'auth-check.ru', NOT Microsoft!",
    attachment:
      "📎 Dangerous HTML Attachment: '.html' attachments open a local fake login page in your browser to bypass email URL filters.",
  };

  const clueFeedback = document.getElementById("clue-feedback");
  document.querySelectorAll(".clue-btn").forEach((btn) => {
    btn.addEventListener("click", () => {
      btn.classList.add("inspected");
      const msg = clueExplanations[btn.dataset.clue];
      clueFeedback.innerHTML = `<strong>Inspector Output:</strong> ${msg}`;
    });
  });

  // Module 4: Checklist Counter
  const defenseChecks = document.querySelectorAll(".defense-check");
  const checklistStatus = document.getElementById("checklist-status");
  defenseChecks.forEach((cb) => {
    cb.addEventListener("change", () => {
      const checked = document.querySelectorAll(".defense-check:checked").length;
      checklistStatus.textContent = `${checked} of ${defenseChecks.length} habits reviewed`;
    });
  });

  // Module 5: Case Study Tabs
  const caseTabs = document.querySelectorAll(".case-tab");
  const casePanels = document.querySelectorAll(".case-panel");
  caseTabs.forEach((tab) => {
    tab.addEventListener("click", () => {
      caseTabs.forEach((t) => t.classList.remove("active"));
      casePanels.forEach((p) => p.classList.remove("active"));
      tab.classList.add("active");
      document.getElementById(tab.dataset.case).classList.add("active");
    });
  });

  // Module 6: Knowledge Check Quiz
  const quizData = [
    {
      question:
        "1. You hover over a link in an email and see 'https://portal.office.com.verify-session.net/login'. Which domain actually hosts this page?",
      options: [
        "office.com",
        "portal.office.com",
        "verify-session.net",
        "microsoft.com",
      ],
      answer: 2,
      explanation:
        "The real domain is always immediately to the left of the first single slash ('/'). Here, 'portal.office.com' is just a deceptive subdomain of 'verify-session.net'.",
    },
    {
      question:
        "2. A website shows a padlock icon (HTTPS) in the browser address bar. What does that guarantee?",
      options: [
        "The website is 100% legitimate and safe",
        "Your connection to that server is encrypted, even if the site is a phishing clone",
        "The site has been verified by your company's IT team",
        "Your password manager will automatically trust it",
      ],
      answer: 1,
      explanation:
        "HTTPS only encrypts traffic in transit. Attackers routinely obtain free SSL/TLS certificates for fake phishing domains.",
    },
    {
      question:
        "3. You receive 15 MFA approval push notifications on your phone at 11:30 PM, followed by a message from 'IT Support' asking you to tap Approve to fix a glitch. What is this attack?",
      options: [
        "Clone Phishing",
        "MFA Fatigue (Push Bombing) + Pretexting",
        "Quishing",
        "SQL Injection",
      ],
      answer: 1,
      explanation:
        "Attackers with your leaked password flood your phone with MFA prompts and impersonate IT to trick you into approving access. Never approve unexpected MFA prompts.",
    },
    {
      question:
        "4. Your finance team receives an email from a known vendor's lookalike domain asking to update bank routing details for an urgent invoice. What is the safest action?",
      options: [
        "Reply to the email asking if it's legitimate",
        "Update the details immediately to avoid late fees",
        "Call the vendor using a previously verified phone number (out-of-band verification)",
        "Check if the email has a company logo at the bottom",
      ],
      answer: 2,
      explanation:
        "Replying to the email just messages the attacker. Always verify payment or bank changes out-of-band using a trusted phone number on file.",
    },
    {
      question:
        "5. Why is a password manager effective against fake login pages?",
      options: [
        "It blocks all incoming emails automatically",
        "It only autofills credentials when the exact legitimate domain matches",
        "It replaces the need for MFA",
        "It scans PDF attachments for viruses",
      ],
      answer: 1,
      explanation:
        "If a fake login page uses a lookalike domain (e.g., 'paypa1.com'), your password manager won't autofill—giving you an immediate warning.",
    },
  ];

  const quizContainer = document.getElementById("quiz-container");
  const retakeBtn = document.getElementById("retake-quiz-btn");
  const quizScoreBadge = document.getElementById("quiz-score-badge");

  let currentQ = 0;
  let score = 0;

  function renderQuestion() {
    retakeBtn.style.display = "none";
    if (currentQ >= quizData.length) {
      const pct = Math.round((score / quizData.length) * 100);
      const passed = pct >= 80;
      quizScoreBadge.textContent = `Quiz: ${score}/${quizData.length} (${pct}%)`;
      quizContainer.innerHTML = `
        <h3>${passed ? "🎉 Training Complete!" : "📘 Keep Practicing!"}</h3>
        <p class="lead" style="margin-top:0.5rem;">
          You scored <strong>${score} out of ${quizData.length}</strong> (${pct}%).
          ${
            passed
              ? "Great job! You demonstrated strong awareness of phishing indicators and social engineering tactics."
              : "Review Modules 2 and 3 and retake the quiz to aim for 80% or higher."
          }
        </p>
      `;
      retakeBtn.style.display = "inline-block";
      return;
    }

    const item = quizData[currentQ];
    quizContainer.innerHTML = `
      <div class="pill">Question ${currentQ + 1} of ${quizData.length}</div>
      <div class="quiz-question">${item.question}</div>
      <div class="quiz-options">
        ${item.options
          .map(
            (opt, idx) =>
              `<button class="quiz-option" data-idx="${idx}">${opt}</button>`
          )
          .join("")}
      </div>
      <div id="quiz-feedback"></div>
    `;

    const optionBtns = quizContainer.querySelectorAll(".quiz-option");
    const feedbackEl = document.getElementById("quiz-feedback");

    optionBtns.forEach((btn) => {
      btn.addEventListener("click", () => {
        const chosen = Number(btn.dataset.idx);
        optionBtns.forEach((b) => (b.disabled = true));
        if (chosen === item.answer) {
          btn.classList.add("correct");
          score += 1;
        } else {
          btn.classList.add("wrong");
          optionBtns[item.answer].classList.add("correct");
        }

        feedbackEl.innerHTML = `
          <div class="quiz-explanation">
            <strong>${chosen === item.answer ? "✅ Correct!" : "❌ Not quite."}</strong>
            ${item.explanation}
          </div>
          <button class="btn btn-primary" id="next-q-btn">
            ${currentQ + 1 < quizData.length ? "Next Question →" : "See Results"}
          </button>
        `;

        document.getElementById("next-q-btn").addEventListener("click", () => {
          currentQ += 1;
          renderQuestion();
        });
      });
    });
  }

  retakeBtn.addEventListener("click", () => {
    currentQ = 0;
    score = 0;
    renderQuestion();
  });

  renderQuestion();
  updateProgress();
})();
