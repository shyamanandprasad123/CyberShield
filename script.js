function analyzeText() {

    const input = document.getElementById("inputText").value.trim();

    if (input.length === 0) {
        alert("Please paste a suspicious message or URL first.");
        return;
    }

    const text = input.toLowerCase();

    let score = 0;
    let issues = [];

    let phishingPoints = 0;
    let arrestPoints = 0;
    let appPoints = 0;
    let urlPoints = 0;


    /* =========================
       PATTERN DATABASE
       ========================= */

    const urgencyWords = [
        "urgent",
        "immediately",
        "act now",
        "last warning",
        "within 24 hours",
        "today",
        "right now",
        "limited time",
        "do it now"
    ];

    const credentialWords = [
        "password",
        "otp",
        "one time password",
        "pin",
        "cvv",
        "verification code",
        "login details",
        "bank details",
        "card details"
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
        "lottery",
        "money",
        "₹",
        "rs ",
        "inr"
    ];

    const accountWords = [
        "account blocked",
        "account suspended",
        "account will be closed",
        "verify your account",
        "bank account",
        "account verification",
        "kyc"
    ];

    const phishingWords = [
        "click here",
        "verify now",
        "login now",
        "confirm your account",
        "security alert",
        "unusual activity",
        "your account",
        "claim your reward",
        "free gift"
    ];


    /* DIGITAL ARREST */

    const authorityWords = [
        "police",
        "cbi",
        "cyber crime",
        "cybercrime",
        "ed officer",
        "enforcement directorate",
        "rbi",
        "court",
        "customs",
        "government officer",
        "police officer",
        "investigation officer"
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
        "video-call",
        "interrogation",
        "money laundering",
        "illegal transaction",
        "stay on the call",
        "do not disconnect"
    ];


    /* MALICIOUS APPLICATION */

    const appWords = [
        ".apk",
        "download apk",
        "install this app",
        "install application",
        "install this application",
        "unknown app",
        "screen sharing",
        "screen-share",
        "accessibility permission",
        "enable accessibility",
        "remote access",
        "remote control",
        "anydesk",
        "teamviewer"
    ];


    /* =========================
       HELPER
       ========================= */

    function containsAny(words) {
        return words.some(word => text.includes(word));
    }


    /* =========================
       PHISHING ANALYSIS
       ========================= */

    if (containsAny(urgencyWords)) {

        score += 10;
        phishingPoints += 20;

        issues.push(
            "Urgent or pressure-based language detected."
        );
    }

    if (containsAny(credentialWords)) {

        score += 20;
        phishingPoints += 30;

        issues.push(
            "Request for sensitive information such as OTP, PIN, CVV or password detected."
        );
    }

    if (containsAny(moneyWords)) {

        score += 10;
        phishingPoints += 15;

        issues.push(
            "Payment, money, reward or refund-related language detected."
        );
    }

    if (containsAny(accountWords)) {

        score += 15;
        phishingPoints += 20;

        issues.push(
            "Possible account suspension or verification scam detected."
        );
    }

    if (containsAny(phishingWords)) {

        score += 10;
        phishingPoints += 15;

        issues.push(
            "Common phishing-style instructions detected."
        );
    }


    /* =========================
       DIGITAL ARREST
       ========================= */

    if (containsAny(authorityWords)) {

        score += 15;
        arrestPoints += 30;

        issues.push(
            "Possible impersonation of a government, police or financial authority detected."
        );
    }

    if (containsAny(arrestWords)) {

        score += 20;
        arrestPoints += 40;

        issues.push(
            "Threats of arrest, legal action or suspicious video-call activity detected."
        );
    }


    /* =========================
       MALICIOUS APPLICATION
       ========================= */

    if (containsAny(appWords)) {

        score += 25;
        appPoints += 60;

        issues.push(
            "Potentially risky application, remote-access tool or device-permission request detected."
        );
    }


    /* =========================
       URL ANALYSIS
       ========================= */

    const urlPattern = /(https?:\/\/[^\s]+)/gi;
    const urls = input.match(urlPattern);

    if (urls) {

        urls.forEach(url => {

            const cleanURL = url.replace(/[.,!?;]+$/, "");
            const lowerURL = cleanURL.toLowerCase();


            /* HTTP */

            if (lowerURL.startsWith("http://")) {

                score += 10;
                urlPoints += 20;

                issues.push(
                    "URL uses HTTP instead of HTTPS."
                );
            }


            /* @ symbol */

            if (lowerURL.includes("@")) {

                score += 15;
                urlPoints += 25;

                issues.push(
                    "URL contains '@', which can be used in deceptive URLs."
                );
            }


            /* URL shorteners */

            const shorteners = [
                "bit.ly",
                "tinyurl.com",
                "t.co/",
                "is.gd",
                "cutt.ly",
                "shorturl.at"
            ];

            if (shorteners.some(domain => lowerURL.includes(domain))) {

                score += 15;
                urlPoints += 25;

                issues.push(
                    "URL shortening service detected. The final destination should be verified."
                );
            }


            /* Dangerous file extensions */

            const dangerousExtensions = [
                ".apk",
                ".exe",
                ".scr",
                ".bat",
                ".cmd",
                ".msi"
            ];

            if (
                dangerousExtensions.some(
                    extension => lowerURL.includes(extension)
                )
            ) {

                score += 25;
                urlPoints += 40;

                issues.push(
                    "URL appears to reference a potentially executable or installable file."
                );
            }


            /* IP address */

            const ipPattern =
                /https?:\/\/(?:\d{1,3}\.){3}\d{1,3}/;

            if (ipPattern.test(cleanURL)) {

                score += 20;
                urlPoints += 30;

                issues.push(
                    "URL uses an IP address instead of a normal domain."
                );
            }


            /* Domain analysis */

            try {

                const urlObject = new URL(cleanURL);

                const hostParts =
                    urlObject.hostname.split(".");

                if (hostParts.length >= 4) {

                    score += 10;
                    urlPoints += 15;

                    issues.push(
                        "URL contains an unusually large number of subdomains."
                    );
                }

            } catch (error) {

                score += 10;
                urlPoints += 15;

                issues.push(
                    "URL format could not be safely interpreted."
                );
            }

        });

    }


    /* =========================
       LIMIT CATEGORY SCORES
       ========================= */

    phishingPoints = Math.min(phishingPoints, 100);
    arrestPoints = Math.min(arrestPoints, 100);
    appPoints = Math.min(appPoints, 100);
    urlPoints = Math.min(urlPoints, 100);

    score = Math.min(score, 100);


    /* =========================
       RISK LEVEL
       ========================= */

    let level;
    let description;
    let badge;


    if (score >= 75) {

        level = "CRITICAL / HIGH RISK";
        badge = "HIGH RISK";

        description =
            "Multiple strong warning signs were detected. Treat this content as highly suspicious.";

    } else if (score >= 50) {

        level = "HIGH RISK";
        badge = "HIGH RISK";

        description =
            "Several suspicious characteristics were detected. Verify independently before taking action.";

    } else if (score >= 25) {

        level = "MEDIUM RISK";
        badge = "MEDIUM";

        description =
            "Some warning signs were detected. Be cautious and verify the source.";

    } else {

        level = "LOW RISK";
        badge = "LOW";

        description =
            "Few common warning signs were detected. This does not guarantee that the content is safe.";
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

    document.getElementById("result")
        .classList.remove("hidden");


    document.getElementById("score")
        .textContent = score;


    document.getElementById("riskLevel")
        .textContent = level;


    document.getElementById("riskDescription")
        .textContent = description;


    document.getElementById("riskBadge")
        .textContent = badge;


    document.getElementById("recommendationText")
        .textContent = recommendation;


    /* =========================
       CATEGORY STATUS
       ========================= */

    setCategoryStatus(
        "phishingStatus",
        phishingPoints
    );

    setCategoryStatus(
        "arrestStatus",
        arrestPoints
    );

    setCategoryStatus(
        "appStatus",
        appPoints
    );

    setCategoryStatus(
        "urlStatus",
        urlPoints
    );


    /* =========================
       WARNING LIST
       ========================= */

    const issueList =
        document.getElementById("issueList");

    issueList.innerHTML = "";


    issues.forEach(issue => {

        const li =
            document.createElement("li");

        li.textContent =
            "⚠️ " + issue;

        issueList.appendChild(li);

    });


    /* =========================
       SCORE CIRCLE
       ========================= */

    const circle =
        document.getElementById("scoreCircle");


    if (score >= 75) {

        circle.style.borderColor = "#d92d20";

    } else if (score >= 50) {

        circle.style.borderColor = "#f79009";

    } else if (score >= 25) {

        circle.style.borderColor = "#fdb022";

    } else {

        circle.style.borderColor = "#12b76a";
    }


    /* =========================
       RISK BADGE COLOR
       ========================= */

    const badgeElement =
        document.getElementById("riskBadge");


    if (score >= 50) {

        badgeElement.style.background = "#fee4e2";
        badgeElement.style.color = "#b42318";

    } else if (score >= 25) {

        badgeElement.style.background = "#fff4e5";
        badgeElement.style.color = "#b54708";

    } else {

        badgeElement.style.background = "#ecfdf3";
        badgeElement.style.color = "#027a48";
    }


    /* =========================
       SCROLL
       ========================= */

    document.getElementById("result")
        .scrollIntoView({
            behavior: "smooth"
        });
}


/* =========================
   CATEGORY STATUS FUNCTION
   ========================= */

function setCategoryStatus(elementID, points) {

    const element =
        document.getElementById(elementID);


    if (points >= 60) {

        element.textContent =
            "High risk detected";

        element.style.color =
            "#d92d20";

    } else if (points >= 30) {

        element.textContent =
            "Warning signs detected";

        element.style.color =
            "#f79009";

    } else if (points > 0) {

        element.textContent =
            "Low indicators";

        element.style.color =
            "#667085";

    } else {

        element.textContent =
            "No indicators detected";

        element.style.color =
            "#12b76a";
    }
}


/* =========================
   SAMPLE
   ========================= */

function loadSample() {

    document.getElementById("inputText").value =
        "URGENT! Your SBI bank account will be blocked today. " +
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

    document.getElementById("score")
        .textContent = "0";

    document.getElementById("scoreCircle")
        .style.borderColor = "#12b76a";

    document.getElementById("riskBadge")
        .textContent = "LOW";

    document.getElementById("riskBadge")
        .style.background = "#ecfdf3";

    document.getElementById("riskBadge")
        .style.color = "#027a48";

}