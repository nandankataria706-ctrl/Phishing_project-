# AI-Based Phishing Website Detector — Render Deployment

## Files included
This deployment folder contains the Flask application, feature extraction modules, trained model, model feature metadata, HTML template, feedback log, and deployment configuration. Training datasets, charts, temporary files, and the local virtual environment are not needed to run the live app and are not included.

## Deploy on Render
1. Create a GitHub repository and upload the contents of this folder to the repository root.
2. Sign in to Render and choose **New + → Web Service**.
3. Connect the GitHub repository.
4. Select **Python** as the runtime.
5. Set Build Command to: `pip install -r requirements.txt`
6. Set Start Command to: `gunicorn app:app`
7. Choose a plan and click **Deploy Web Service**.
8. Wait until the service status is **Live**. Open the `onrender.com` URL shown by Render.

The included `render.yaml` has the same basic service settings and may be used with Render Blueprint deployment.

## Test before evaluation
- Open the public URL in a private/incognito browser window.
- Confirm the home page loads.
- Test one URL from the application's trusted-domain list (for example `https://youtube.com`).
- Test one other reachable URL and confirm that a result is displayed.
- Submit feedback and confirm the page responds successfully.
- Refresh the page and repeat the main check once before the evaluation.

## Notes
- A free Render service may sleep after inactivity, so open it and test it shortly before the evaluation.
- The application fetches URLs supplied by users. Use it only for a controlled academic demonstration and do not treat its predictions as a security guarantee.
- The feedback log is stored on the service filesystem; on free/ephemeral hosting it may not be permanent across redeployments.
