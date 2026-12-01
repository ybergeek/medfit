# Medfit Plan 4: Public Address with Cloudflare Access

**Goal:** Reach Medfit from the internet at `https://medfit.stuvsta.win`, behind Cloudflare Access and the app's own login.

**Status of the code:** done and tested (commit `cb1bcbf`, image `ghcr.io/ybergeek/medfit:0.3.0`, pushed). The app verifies the Cloudflare Access token on every request except `/healthz`. This runbook is the rollout.

**Values**
- Hostname: `medfit.stuvsta.win`
- Team domain: `stuvsta.cloudflareaccess.com`
- Audience tag: given by Cloudflare in Step 1 (an identifier, not a secret)
- Tunnel: `homelab-k8s`, in the cluster, configured in `apps/cloudflared/configmap.yaml`
- First allowed email: `alf.jansson66@gmail.com`

**Order matters.** The Access application must exist before the hostname resolves, and the app is deployed with the Access check before the tunnel serves it. Even if a step is skipped, the app answers 403 to any request without a valid Access token.

---

## Step 1 (you): Create the Access application

In the Cloudflare dashboard, Zero Trust:

1. **Settings, Authentication:** make sure **One-time PIN** is enabled as a login method (it is by default).
2. **Access, Applications, Add an application, Self-hosted.**
3. Application name `Medfit`. Session duration: 24 hours (or longer if you prefer).
4. **Public hostname:** subdomain `medfit`, domain `stuvsta.win`, path empty.
5. **Policy:** name `Family`, action **Allow**, rule **Include, Emails**: `alf.jansson66@gmail.com`. Add more addresses later by editing this policy.
6. Save. Open the application again and copy the **Application Audience (AUD) Tag** (a long hexadecimal string, shown in the application's overview).

Send the AUD tag to the person running this runbook.

## Step 2: Deploy the app with the Access check (not public yet)

In the homelab repo, `apps/medfit/deployment.yaml`:

- image `ghcr.io/ybergeek/medfit:0.3.0`
- remove the `MEDFIT_COOKIE_SECURE` variable and its comment (cookies become `Secure` again)
- `MEDFIT_BASE_URL` becomes `https://medfit.stuvsta.win`
- add, next to the other variables:

```yaml
            - name: MEDFIT_ACCESS_TEAM_DOMAIN
              value: "stuvsta.cloudflareaccess.com"
            - name: MEDFIT_ACCESS_AUD
              value: "<the AUD tag from Step 1>"
```

Commit, push, and reconcile Flux. Expected log lines: `requiring Cloudflare Access tokens from stuvsta.cloudflareaccess.com` and no "NOT being checked" warning. From now on `kubectl port-forward` shows `403`, which is correct. Use `kubectl exec ... medfit ...` for administration.

## Step 3: Add the hostname to the tunnel

In `apps/cloudflared/configmap.yaml`, before the catch-all `http_status:404` entry:

```yaml
      # medfit: gym class booking. Cloudflare Access in front, plus the app's login.
      - hostname: medfit.stuvsta.win
        service: http://medfit.medfit.svc.cluster.local:80
```

Commit, push, reconcile. The cloudflared pods restart with the new config (the deployment restarts on ConfigMap changes).

## Step 4 (you): Create the DNS route

On rp5 (needs your Tailscale login):

```bash
ssh rp5 "cloudflared tunnel route dns homelab-k8s medfit.stuvsta.win"
```

Or in the dashboard: Zero Trust, Networks, Tunnels, `homelab-k8s`, add the hostname.

## Step 5: Check it

1. Open `https://medfit.stuvsta.win` in a private browser window. Expected: the Cloudflare Access login page, not Medfit.
2. Enter `alf.jansson66@gmail.com`, receive the one-time code, enter it. Expected: the Medfit sign-in page.
3. Sign in with your Medfit account. (If you have not set a password yet, create a link first:
   `kubectl -n medfit exec deploy/medfit -- medfit invite alf.jansson66@gmail.com Alf` and open it in the same browser after passing Access.)
4. From a terminal, without Access: `curl -i https://medfit.stuvsta.win/` should be a redirect to the Cloudflare login (302), never a Medfit page.
5. From inside the cluster, bypassing Cloudflare: `curl -i http://medfit.medfit.svc.cluster.local/` should be `403`. (Run it in a throwaway pod.)

## Step 6: Add family members

For each person:

1. Add their email to the `Family` policy in Cloudflare Access.
2. `kubectl -n medfit exec deploy/medfit -- medfit invite <email> <name>` and send them the printed link. The link starts with `https://medfit.stuvsta.win/invite/`, works once, and only for the invited email address.
3. They open it, pass the Access login with the same email, choose a password, then enter their gym login in Settings.

## Rollback

Remove the hostname from `apps/cloudflared/configmap.yaml` and push. The site is then unreachable from the internet. The scheduler keeps booking regardless; the web interface only changes what you see and configure.
