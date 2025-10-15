import json, uuid
from flask import Flask, redirect, request, render_template
from google.oauth2 import id_token
from google_auth_oauthlib.flow import Flow
import google.auth.transport.requests
from oauthlib.oauth2.rfc6749.errors import OAuth2Error
from config import DOMAIN_NAME, CALLBACK_ROUTE

google_creds_json = "client_secret.json"

with open(google_creds_json) as fp:
    creds = json.load(fp)
    GOOGLE_CLIENT_ID = creds["web"]["client_id"]
    GOOGLE_CLIENT_SECRET = creds["web"]["client_secret"]


# The secrete uuid used to cross verify students
def generate_uuid(email: str) -> str:
    return uuid.uuid5(uuid.NAMESPACE_URL, f"{GOOGLE_CLIENT_SECRET}/{email}").hex


app = Flask(__name__)
app.secret_key = GOOGLE_CLIENT_SECRET

flow = Flow.from_client_secrets_file(
    client_secrets_file=google_creds_json,
    scopes=[
        "https://www.googleapis.com/auth/userinfo.profile",
        "https://www.googleapis.com/auth/userinfo.email",
        "openid",
    ],
    redirect_uri=f"https://{DOMAIN_NAME}",
)


@app.route(CALLBACK_ROUTE)
def callback():
    try:
        flow.fetch_token(authorization_response=request.url)
        return get_response()
    except OAuth2Error as err:
        # breakpoint()
        print(err)
        return sign_in()


def sign_in():
    authorization_url, state = flow.authorization_url()
    return redirect(authorization_url)


def get_response():
    token_request = google.auth.transport.requests.Request()

    id_info: dict = id_token.verify_oauth2_token(
        id_token=flow.credentials.id_token,
        request=token_request,
        audience=GOOGLE_CLIENT_ID,
        clock_skew_in_seconds=1,
    )

    email: str = id_info["email"]
    if not email.endswith("bracu.ac.bd"):
        return render_template("prompt_sign_in.html", callback_route=CALLBACK_ROUTE)
    return render_template("copy_uuid_hex.html", uuid_hex=generate_uuid(email))


if __name__ == "__main__":
    app.run(host="0.0.0.0", debug=True)
