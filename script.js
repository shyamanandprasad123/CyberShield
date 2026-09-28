function analyzeText() {

    const input = document.getElementById("inputText").value.trim();

    if (input.length === 0) {
        alert("Please paste a message or URL first.");
        return;
    }

    const text = input.toLowerCase();

    let score = 0;
    let issues = [];

    /* =========================
       PHISHING DETECTION
       ========================= */

    const urgencyWords = [
        "urgent",
        "immediately",
        "act now",
        "last warning",
        "within 24 hours",
        "today",
        "right now"
    ];

    const credentialWords = [
        "password",
        "otp",
        "one time password",
        "pin",
        "cvv",
        "verification code",
        "login details"
    ];

    const moneyWords = [
        "payment",
        "pay",
        "transfer money",
        "send money",
        "refund",
        "prize",
        "reward",
        "cashback",
        "lottery"
    ];

    const accountWords = [
        "account blocked",
        "account suspended",
        "account will be closed",
        "verify your account",
        "bank account"
    ];

    /* =========================
       DIGITAL ARREST DETECTION
       ========================= */

    const authorityWords = [
        "police",
        "cbi",
        "cyber crime",
        "ed officer",
        "enforcement directorate",
        "rbi",
        "court",
        "customs",
        "government officer"
    ];

    const arrestWords = [
        "arrest",
        "arrested",
        "criminal case",
        "fir",
        "warrant",
        "legal action",
        "digital arrest",
        "video call",
        "interrogation"
    ];

    /* =========================
       MALICIOUS APPLICATION DETECTION
       ========================= */

    const appWords = [
        ".apk",
        "download apk",
        "install this app",
        "install application",
        "unknown app",
        "screen sharing",
        "accessibility permission",
        "enable accessibility"
    ];

    /* =========================
       HELPER FUNCTION
       ========================= */

    function containsAny(words) {
        return words.some(word => text.includes(word));
    }

    /* =========================
       APPLY SCORING
       ========================= */

    if (containsAny(urgencyWords)) {
        score += 15;
        issues.push("Urgent or pressure-based language detected.");
    }

    if (containsAny(credentialWords)) {
        score += 25;
        issues.push("Request for sensitive credentials such as OTP, PIN, CVV or password detected.");
    }

    if (containsAny(moneyWords)) {
        score += 15;
        issues.push("Payment, money, reward or refund-related language detected.");
    }

    if (containsAny(accountWords)) {
        score += 15;
        issues.push("Possible account suspension or verification scam detected.");
    }

    if (containsAny(authorityWords)) {
        score += 15;
        issues.push("Possible impersonation of a government, police or financial authority detected.");
    }

    if (containsAny(arrestWords)) {
        score += 25;
        issues.push("Threats of arrest, legal action or suspicious video-call activity detected.");
    }

    if (containsAny(appWords)) {
        score += 25;
        issues.push("Potentially risky application or device-permission request detected.");
    }

    /* =========================
       URL ANALYSIS
       ========================= */

    const urlPattern = /(https?:\/\/[^\s]+)/gi;
    const urls = input.match(urlPattern);

    if (urls) {

        urls.forEach(url => {

            const lowerURL = url.toLowerCase();

            if (lowerURL.startsWith("http://")) {
                score += 10;
                issues.push("URL uses HTTP instead of HTTPS.");
            }

            if (lowerURL.includes("@")) {
                score += 15;
                issues.push("URL contains '@', which can be used in deceptive URLs.");
            }

            if (lowerURL.includes("bit.ly") ||
                lowerURL.includes("tinyurl") ||
                lowerURL.includes("t.co/")) {

                score += 15;
                issues.push("URL shortening service detected. Destination should be verified.");
            }

            const suspiciousExtensions = [
                ".apk",
                ".exe",
                ".scr",
                ".bat"
            ];

            if (suspiciousExtensions.some(ext => lowerURL.includes(ext))) {
                score += 25;
                issues.push("URL appears to reference a potentially executable file.");
            }

            /* IP address instead of domain name */

            const ipPattern =
                /https?:\/\/(?:\d{1,3}\.){3}\d{1,3}/;

            if (ipPattern.test(url)) {
                score += 20;
                issues.push("URL uses an IP address instead of a normal domain.");
            }

            /* Excessive subdomains */

            try {

                const urlObject = new URL(url);

                const hostParts =
                    urlObject.hostname.split(".");

                if (hostParts.length >= 4) {
                    score += 10;
                    issues.push("URL contains an unusually large number of subdomains.");
                }

            } catch (error) {
                score += 10;
                issues.push("URL format could not be safely interpreted.");
            }
        });
    }

    /* =========================
       LIMIT SCORE
       ========================= */

    score = Math.min(score, 100);

    /* =========================
       RISK LEVEL
       ========================= */

    let level;
    let description;

    if (score >= 75) {

        level = "🔴 CRITICAL / HIGH RISK";
        description =
            "Multiple strong warning signs were detected. Treat this content as highly suspicious.";

    } else if (score >= 50) {

        level = "🟠 HIGH RISK";
        description =
            "Several suspicious characteristics were detected. Verify independently before taking action.";

    } else if (score >= 25) {

        level = "🟡 MEDIUM RISK";
        description =
            "Some warning signs were detected. Be cautious and verify the source.";

    } else {

        level = "🟢 LOW RISK";
        description =
            "Few common warning signs were detected. However, this does not guarantee that the content is safe.";
    }

    /* =========================
       NO ISSUES
       ========================= */

    if (issues.length === 0) {
        issues.push(
            "No major patterns from this basic rule set were detected."
        );
    }

    /* =========================
       RECOMMENDATION
       ========================= */

    let recommendation;

    if (score >= 50) {

        recommendation =
            "Do not click suspicious links, install unknown applications, transfer money, or share OTPs, passwords, PINs or other sensitive information. Verify the request using an official source.";

    } else if (score >= 25) {

        recommendation =
            "Be cautious. Do not act under pressure. Verify the sender, website and request independently before sharing information or making payments.";

    } else {

        recommendation =
            "No major warning patterns were detected, but remain cautious. Do not share sensitive information unless you trust and independently verify the source.";
    }

    /* =========================
       DISPLAY RESULTS
       ========================= */

    document.getElementById("result").classList.remove("hidden");

    document.getElementById("score").textContent = score;

    document.getElementById("riskLevel").textContent = level;

    document.getElementById("riskDescription").textContent =
        description;

    document.getElementById("recommendationText").textContent =
        recommendation;

    const issueList =
        document.getElementById("issueList");

    issueList.innerHTML = "";

    issues.forEach(issue => {

        const li = document.createElement("li");

        li.textContent = "⚠️ " + issue;

        issueList.appendChild(li);
    });

    /* Change score-circle appearance */

    const circle =
        document.getElementById("scoreCircle");

    if (score >= 75) {
        circle.style.border = "8px solid #d92d20";
    } else if (score >= 50) {
        circle.style.border = "8px solid #f79009";
    } else if (score >= 25) {
        circle.style.border = "8px solid #fdb022";
    } else {
        circle.style.border = "8px solid #12b76a";
    }

    /* Scroll to result */

    document.getElementById("result")
        .scrollIntoView({
            behavior: "smooth"
        });
}


/* =========================
   SAMPLE MESSAGE
   ========================= */

function loadSample() {

    document.getElementById("inputText").value =
        "URGENT! Your bank account will be blocked today. " +
        "Verify your account immediately. " +
        "Send your OTP and click this link: " +
        "http://example.com/verify";
}


/* =========================
   CLEAR
   ========================= */

function clearAll() {

    document.getElementById("inputText").value = "";

    document.getElementById("result")
        .classList.add("hidden");

    document.getElementById("score").textContent = "0";

    document.getElementById("scoreCircle")
        .style.border = "none";

}