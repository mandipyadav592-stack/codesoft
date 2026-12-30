# Phishing Awareness Program

A static browser-based learning experience that teaches users to identify phishing messages, deceptive websites, and common social-engineering tactics.

## Learning modules

1. **Phishing fundamentals:** bulk phishing, spear phishing, business email compromise, smishing, vishing, clone phishing, and QR-code phishing.
2. **Email and website inspection:** an interactive mock email inspector, sender/domain analysis, URL deception, HTTPS limitations, and fake login-page indicators.
3. **Social engineering:** urgency, authority, curiosity, pretexting, reciprocity, and MFA fatigue.
4. **Practical defenses:** a user-operated anti-phishing checklist.
5. **Scenario studies:** examples of credential theft and payment fraud patterns.
6. **Knowledge check:** a short quiz with explanations and a score summary.

## Run locally

No backend, package manager, or build process is needed. Open index.html in a modern browser, or serve the folder from the repository root:

    python -m http.server 8080 --directory phishing_awareness

Then visit http://localhost:8080.

## How to use

- Move through the six modules using the sidebar and navigation buttons.
- Select highlighted items in the sample email to inspect the warning signs.
- Tick the checklist items to review safer habits.
- Complete the quiz and review the feedback; you can retake it.

## Privacy and scope

This is a client-side educational simulation. It does not connect to a mailbox, inspect real email, collect credentials, send quiz answers to a server, or determine whether an actual message is malicious. Do not use the mock examples as a real-world detection engine.

## Accessibility and content notes

Keyboard navigation, screen-reader review, and resettable progress would be useful future improvements. Any statistical claim added to the interface should include a reputable source and a date.

## Further reading

- CISA: https://www.cisa.gov/secure-our-world/recognize-and-report-phishing
- FTC: https://consumer.ftc.gov/articles/how-recognize-and-avoid-phishing-scams
