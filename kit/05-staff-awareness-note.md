# Staff awareness note

**Subject: A website should never ask you to paste a command**

To all staff,

Attackers have a trick that is working well right now. A website pretends to check that you're human, or claims something is broken and offers a fix. It then asks you to press a few keys and paste something it has quietly copied for you. That something is a command. Running it installs remote-control software that lets a stranger see and use your computer. Nothing looks wrong afterwards: your computer keeps working normally while they watch.

We recently responded to an incident that started this way. Nobody is in trouble, and we aren't naming anyone. We're sharing it because the trick is designed to look routine.

## The warning signs

- A page asks you to press **Windows key + R**, or to open **PowerShell**, **Terminal** or **Command Prompt**.
- A page asks you to press **Ctrl + V** to paste, then **Enter**, somewhere other than a normal text box.
- A "verify you are human", "fix this error" or "update required" box that wants you to do something outside the browser.
- A pop-up that appeared after clicking an advert, or on a site you didn't mean to visit.

Real CAPTCHAs only ask you to click or pick pictures, inside the page. No legitimate website needs you to run a command to prove anything.

## What to do

1. **Stop.** Don't press the keys or paste anything.
2. **Close the tab.**
3. **Report it** to the IT service desk, with the website address if you have it.

## If you already did it

Tell the IT service desk **right away**, and leave the computer switched on. Don't shut it down: switching it on and off can destroy what we need to see what happened. You won't be blamed. Reporting fast is what limits the damage.

Thanks for keeping an eye out.

*Security awareness team*

*Template — training reconstruction, not a real incident. The incident mentioned above is INC-2026-1110-001, a reconstruction of a public training exercise; no real employee or computer was affected. Before sending, replace the second paragraph with your own real event or remove it, then delete this line.*

---

*Writer's note, not for sending:* this matches follow-up 8 of the incident report. In the exercise, the delivery was a PowerShell download; the lure itself wasn't visible, so this note describes the ClickFix pattern that the delivery is consistent with, without claiming it was proven. It doesn't name the user, per the report's communication plan.
