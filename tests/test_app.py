import os
from pathlib import Path
from fastapi.testclient import TestClient
from backend.app import create_app
from backend.security import totp_now


def client(tmp_path: Path):
    os.environ["PTO_SETUP_TOKEN"]="test-setup-token"
    app=create_app(f"sqlite+pysqlite:///{tmp_path/'test.db'}", tmp_path/"data")
    return TestClient(app), app


def activate(c, app):
    r=c.post('/v1/setup',json={"setup_token":"test-setup-token","display_name":"Principal #001","email":"p@example.com","password":"LongEnoughPassword!"}); assert r.status_code==200
    secret=r.json()['totp_secret']
    r=c.post('/v1/setup/confirm',json={"code":totp_now(secret)}); assert r.status_code==200
    r=c.post('/v1/login',json={"email":"p@example.com","password":"LongEnoughPassword!","code":totp_now(secret)}); assert r.status_code==200
    return secret


def test_operational_flow(tmp_path):
    c, app=client(tmp_path); secret=activate(c,app)
    r=c.post('/v1/action-intents',json={"principal_id":"principal-001","agent_id":"financial-agent-001","domain":"financial","action":"pay_new_beneficiary","amount":700,"attributes":{}})
    assert r.status_code==200 and r.json()['decision']=='APPROVE'
    aid=r.json()['approval_id']
    r=c.post(f'/v1/approvals/{aid}',json={"decision":"APPROVE","note":"test"}); assert r.status_code==200 and r.json()['decision']=='AUTO'
    rows=c.get('/v1/events').json(); assert len(rows)>=2


def test_policy_expansion_requires_totp(tmp_path):
    c, app=client(tmp_path); secret=activate(c,app)
    p=c.get('/v1/policy').json(); p.pop('_meta',None); p['rules']['financial']['pay_recurring_bill']['approve_above']=1000
    r=c.post('/v1/policy',json={"policy":p,"change_note":"expand"}); assert r.status_code==403
    r=c.post('/v1/policy',json={"policy":p,"change_note":"expand","totp_code":totp_now(secret)}); assert r.status_code==200


def test_delegation_withholds_sensitive_fields(tmp_path):
    c, app=client(tmp_path); activate(c,app)
    r=c.post('/v1/delegations',json={"source_agent_id":"health-agent-001","target_agent_id":"financial-agent-001","payload":{"provider":"X","amount":10,"currency":"USD","diagnosis":"secret"},"ttl_minutes":60})
    data=r.json()['assertion']['disclosed']; assert 'provider' in data and 'diagnosis' not in data

def test_invited_user_isolation(tmp_path):
    c, app = client(tmp_path)
    admin_secret = activate(c, app)
    sent = []
    app.state.send_email = lambda to, subject, body: sent.append((to, subject, body))
    invite = c.post('/v1/principals/invitations', json={"email":"user2@example.com","totp_code":totp_now(admin_secret)})
    assert invite.status_code == 200
    token = sent[-1][2].split("token is: ",1)[1].split(". Expires",1)[0]
    new = c.post('/v1/principals/register', json={"token":token,"display_name":"Principal Two","password":"LongEnoughSecondPassword!"})
    assert new.status_code == 200
    assert new.json()["qr_data_uri"].startswith("data:image/png;base64,iVBORw0KGgo")
    assert new.json()["otpauth_uri"].startswith("otpauth://totp/")
    pid = new.json()["principal_id"]
    assert pid != "principal-001"
    assert c.post('/v1/principals/register', json={"token":token,"display_name":"Again","password":"LongEnoughSecondPassword!"}).status_code == 403
    bad_resume = c.post('/v1/principals/register/resume', json={"token":token,"password":"WrongPasswordThatIsLong"})
    assert bad_resume.status_code == 403
    resume = c.post('/v1/principals/register/resume', json={"token":token,"password":"LongEnoughSecondPassword!"})
    assert resume.status_code == 200
    assert resume.json()["status"] == "pending_mfa"
    assert resume.json()["totp_secret"] == new.json()["totp_secret"]
    assert resume.json()["qr_data_uri"].startswith("data:image/png;base64,iVBORw0KGgo")
    assert c.post('/v1/principals/register/confirm',json={"token":token,"code":totp_now(new.json()["totp_secret"])}).status_code == 200
    assert c.post('/v1/principals/register/resume', json={"token":token,"password":"LongEnoughSecondPassword!"}).status_code == 403
    own = c.post('/v1/vault', json={"domain":"financial","label":"private","payload":{"secret":"admin-only"}})
    assert own.status_code == 200
    admin_item = own.json()["item_id"]
    c.post('/v1/logout')
    assert c.post('/v1/login',json={"email":"user2@example.com","password":"LongEnoughSecondPassword!","code":totp_now(new.json()["totp_secret"])}).status_code == 401
    started = c.post('/v1/auth/email/start',json={"email":"user2@example.com","password":"LongEnoughSecondPassword!"})
    assert started.status_code == 200
    code = sent[-1][2].split("code is ",1)[1].split(".",1)[0]
    assert c.post('/v1/auth/email/verify',json={"email":"user2@example.com","password":"LongEnoughSecondPassword!","code":"000000" if code!="000000" else "111111"}).status_code == 401
    assert c.post('/v1/auth/email/verify',json={"email":"user2@example.com","password":"LongEnoughSecondPassword!","code":code}).status_code == 200
    assert c.post('/v1/auth/email/verify',json={"email":"user2@example.com","password":"LongEnoughSecondPassword!","code":code}).status_code == 401
    assert c.get('/v1/vault').json() == []
    assert c.get(f'/v1/vault/{admin_item}').status_code == 404
    assert c.get('/v1/events').json() == []
    assert c.get('/v1/approvals').json() == []
    assert c.get('/v1/policy').status_code == 200
    agents = c.get('/v1/agents').json()
    assert len(agents) == 3 and all(a["principal_id"] == pid for a in agents)
    own_action = c.post('/v1/action-intents',json={"principal_id":pid,"agent_id":agents[0]["agent_id"],"domain":agents[0]["domain"],"action":"organize_records"})
    assert own_action.status_code == 200
    cross = c.post('/v1/action-intents',json={"principal_id":"principal-001","agent_id":"financial-agent-001","domain":"financial","action":"analyze_accounts"})
    assert cross.status_code == 403
    assert c.post('/v1/principals/invitations',json={"email":"user3@example.com","totp_code":totp_now(new.json()["totp_secret"])}).status_code == 403

def test_email_activation_preserves_existing_account(tmp_path):
    c, app = client(tmp_path)
    admin_secret = activate(c, app)
    sent = []
    app.state.send_email = lambda to, subject, body: sent.append(body)
    r = c.post('/v1/principals/invitations',json={"email":"inactive@example.com","totp_code":totp_now(admin_secret)})
    assert r.status_code == 200
    token = sent[-1].split("token is: ",1)[1].split(". Expires",1)[0]
    created = c.post('/v1/principals/register',json={"token":token,"display_name":"Incomplete","password":"LongEnoughActivationPass!"})
    assert created.status_code == 200
    pid = created.json()["principal_id"]
    assert c.post('/v1/principals/email-activate',json={"email":"inactive@example.com","password":"LongEnoughActivationPass!"}).status_code == 200
    code = sent[-1].split("code is ",1)[1].split(".",1)[0]
    assert c.post('/v1/principals/email-activate/confirm',json={"email":"inactive@example.com","password":"LongEnoughActivationPass!","code":code}).status_code == 200
    assert c.post('/v1/principals/email-activate/confirm',json={"email":"inactive@example.com","password":"LongEnoughActivationPass!","code":code}).status_code == 401
    assert app.state.db.one("SELECT is_active FROM principals WHERE principal_id=:p",{"p":pid})["is_active"] == 1
    assert c.post('/v1/login',json={"email":"p@example.com","password":"LongEnoughPassword!","code":totp_now(admin_secret)}).status_code == 200

def test_admin_remove_permanently_deletes_account(tmp_path):
    c, app = client(tmp_path)
    secret = activate(c, app)
    sent = []
    app.state.send_email = lambda to, subject, body: sent.append(body)
    assert c.get('/v1/admin/principals').status_code == 200
    invite = c.post('/v1/principals/invitations',json={"email":"remove@example.com","totp_code":totp_now(secret)})
    assert invite.status_code == 200
    token = sent[-1].split("token is: ",1)[1].split(". Expires",1)[0]
    created = c.post('/v1/principals/register',json={"token":token,"display_name":"Second User","password":"StrongPassForSecond!"})
    pid = created.json()["principal_id"]
    assert c.post('/v1/principals/email-activate',json={"email":"remove@example.com","password":"StrongPassForSecond!"}).status_code == 200
    code = sent[-1].split("code is ",1)[1].split(".",1)[0]
    assert c.post('/v1/principals/email-activate/confirm',json={"email":"remove@example.com","password":"StrongPassForSecond!","code":code}).status_code == 200
    assert c.post('/v1/admin/principals/principal-001/remove',json={"confirmation_email":"p@example.com","totp_code":totp_now(secret)}).status_code == 403
    assert c.post(f'/v1/admin/principals/{pid}/remove',json={"confirmation_email":"remove@example.com","totp_code":"000000" if totp_now(secret)!="000000" else "111111"}).status_code == 403
    result=c.post(f'/v1/admin/principals/{pid}/remove',json={"confirmation_email":"remove@example.com","totp_code":totp_now(secret)})
    assert result.status_code == 200 and result.json()["data_retained"] is False
    assert app.state.db.one("SELECT principal_id FROM principals WHERE principal_id=:p",{"p":pid}) is None
    assert app.state.db.one("SELECT agent_id FROM agents WHERE principal_id=:p",{"p":pid}) is None
    assert app.state.db.one("SELECT policy_id FROM policy_versions WHERE principal_id=:p",{"p":pid}) is None
    assert c.get('/v1/admin/principals').status_code == 200


def test_admin_creates_user_and_sets_password(tmp_path, monkeypatch):
    monkeypatch.setenv("PTO_ENABLE_TEST_SIGNUP", "1")
    c, app = client(tmp_path)
    secret = activate(c, app)
    account = {"email":"person@example.com","display_name":"Person","password":"abcd1234"}
    assert c.post("/v1/auth/test-signup",json={"username":account["email"],"password":"abcd1234"}).status_code == 403
    assert c.post("/v1/admin/user-accounts",json={**account,"totp_code":"bad"}).status_code == 403
    short = c.post("/v1/admin/user-accounts",json={**account,"password":"short","totp_code":totp_now(secret)})
    assert short.status_code == 422
    created = c.post("/v1/admin/user-accounts",json={**account,"totp_code":totp_now(secret)})
    assert created.status_code == 200, created.text
    pid = created.json()["principal_id"]
    assert c.post("/v1/admin/user-accounts",json={**account,"totp_code":totp_now(secret)}).status_code == 409
    row = app.state.db.one("SELECT display_name,email FROM principals WHERE principal_id=:p",{"p":pid})
    assert row["display_name"] == "Person" and row["email"] == "test:person@example.com"
    assert c.post("/v1/auth/test-login",json={"username":account["email"],"password":"abcd1234"}).status_code == 200
    assert c.post(f"/v1/admin/principals/{pid}/password",json={"password":"newPass1234","totp_code":totp_now(secret)}).status_code == 403
    # Restore administrator session to reset the account password.
    assert c.post("/v1/login",json={"email":"p@example.com","password":"LongEnoughPassword!","code":totp_now(secret)}).status_code == 200
    endpoint = f"/v1/admin/principals/{pid}/password"
    assert c.post(endpoint,json={"password":"newPass1234","totp_code":"bad"}).status_code == 403
    updated = c.post(endpoint,json={"password":"newPass1234","totp_code":totp_now(secret)})
    assert updated.status_code == 200, updated.text
    assert c.post("/v1/auth/test-login",json={"username":account["email"],"password":"abcd1234"}).status_code == 401
    assert c.post("/v1/auth/test-login",json={"username":account["email"],"password":"newPass1234"}).status_code == 200
    assert app.state.db.one("SELECT principal_id FROM principals WHERE principal_id='principal-001'") is not None


def test_admin_controls_display_name_and_rejects_admin_password_reset(tmp_path):
    c, app = client(tmp_path)
    secret = activate(c, app)
    created = c.post("/v1/admin/user-accounts",json={
        "email":"nameduser@example.com","display_name":"Original Name","password":"password123","totp_code":totp_now(secret)
    })
    assert created.status_code == 200, created.text
    pid = created.json()["principal_id"]
    endpoint = f"/v1/admin/principals/{pid}/display-name"
    assert c.post(endpoint,json={"display_name":"Administrator Selected","totp_code":"bad"}).status_code == 403
    assert c.post(endpoint,json={"display_name":"Administrator Selected","totp_code":totp_now(secret)}).status_code == 200
    assert app.state.db.one("SELECT display_name FROM principals WHERE principal_id=:p",{"p":pid})["display_name"] == "Administrator Selected"
    assert c.post("/v1/admin/principals/principal-001/password",json={"password":"ChangedAdminPassword","totp_code":totp_now(secret)}).status_code == 403
    c.post("/v1/auth/test-login",json={"username":"nameduser@example.com","password":"password123"})
    assert c.post(endpoint,json={"display_name":"Unauthorized Name","totp_code":totp_now(secret)}).status_code == 403


def test_user_home_and_admin_login_routes(tmp_path):
    c, app = client(tmp_path)
    home = c.get("/")
    admin = c.get("/admin")
    admin_slash = c.get("/admin/")
    assert home.status_code == 200
    assert admin.status_code == 200
    assert admin_slash.status_code == 200
    html = home.text
    assert 'id="testAccount"' in html
    assert 'id="login"' in html
    assert 'id="setupNotice"' in html
    assert "['/admin','/admin/'].includes(window.location.pathname)" in html
    assert "$('login').classList.toggle('hide',!onAdminRoute" in html
    assert "$('testAccount').classList.toggle('hide',onAdminRoute" in html
    assert 'Administrator Sign In' in admin.text
    assert 'User Account — Sign In' in home.text
    assert 'Create user account</button>' not in home.text
    assert 'Create User Account' in admin.text
    activate(c, app)
    assert c.get("/").status_code == 200
    assert c.get("/admin").status_code == 200
    assert c.get("/v1/status").json()["authenticated"] is True


def test_simulation_button_on_home(tmp_path):
    c, app = client(tmp_path)
    html = c.get('/').text
    assert 'id="simulation"' in html
    assert 'target="_blank"' in html
    assert 'rel="noopener noreferrer"' in html
    assert 'id="logout"' in html


def test_user_can_change_own_password(tmp_path):
    c, app = client(tmp_path)
    secret = activate(c, app)
    created = c.post("/v1/admin/user-accounts",json={
        "email":"changeme@example.com","display_name":"Password User",
        "password":"original123","totp_code":totp_now(secret)
    })
    assert created.status_code == 200, created.text
    endpoint = "/v1/user/password"
    payload = {"current_password":"original123","new_password":"newsecure123","confirm_password":"newsecure123"}
    assert c.post(endpoint,json=payload).status_code == 403  # Administrator session cannot change this way
    assert c.post("/v1/auth/test-login",json={"username":"changeme@example.com","password":"original123"}).status_code == 200
    assert c.post(endpoint,json={**payload,"current_password":"wrong-password"}).status_code == 403
    assert c.post(endpoint,json={**payload,"new_password":"short","confirm_password":"short"}).status_code == 422
    assert c.post(endpoint,json={**payload,"confirm_password":"different123"}).status_code == 422
    assert c.post(endpoint,json={**payload,"new_password":"original123","confirm_password":"original123"}).status_code == 422
    changed = c.post(endpoint,json=payload)
    assert changed.status_code == 200, changed.text
    assert changed.json()["status"] == "password_changed"
    assert c.post("/v1/auth/test-login",json={"username":"changeme@example.com","password":"original123"}).status_code == 401
    assert c.post("/v1/auth/test-login",json={"username":"changeme@example.com","password":"newsecure123"}).status_code == 200
    assert app.state.db.one("SELECT principal_id FROM principals WHERE principal_id='principal-001'") is not None


def test_change_password_requires_authenticated_user_and_ui(tmp_path):
    c, app = client(tmp_path)
    assert c.post("/v1/user/password",json={
        "current_password":"original123","new_password":"different123","confirm_password":"different123"
    }).status_code == 401
    html = c.get("/").text
    assert 'id="userPasswordPanel"' not in html
    assert 'id="changePasswordButton"' in html
    assert 'id="userPasswordDialog"' in html
    assert 'onclick="openPasswordDialog()"' in html
    assert 'id="currentUserPassword"' in html
    assert 'id="newUserSelfPassword"' in html
    assert 'id="confirmUserSelfPassword"' in html
    assert "async function changeMyPassword()" in html
    assert "function toggleDialogPassword(" in html
    assert html.count('onclick="toggleDialogPassword(') == 3
    assert "dlg.showModal()" in html
    assert "closePasswordDialog();" in html
    assert "$('changePasswordButton').classList.toggle('hide',!s.authenticated||isAdmin)" in html
