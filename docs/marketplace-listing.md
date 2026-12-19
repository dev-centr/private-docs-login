# GitHub Marketplace listing copy (draft)

**Status:** Draft only. Do not paste this into a GitHub Marketplace listing, and do not
publish it, until DevCentr confirms that the GitHub App exists and supplies the real
app slug, issuer URL, support URL, and privacy policy URL. Placeholders in this file
are `{issuer}`, `<app-slug>`, and `<org>`.

The GitHub App name in the manifest is **Private Docs Login**. The listing name below
matches that name. Confirm it does not collide with an existing GitHub account name
(Marketplace forbids a listing name that matches someone else's account).

Field guidance follows GitHub's
[Writing a listing description for your app](https://docs.github.com/en/apps/github-marketplace/listing-an-app-on-github-marketplace/writing-a-listing-description-for-your-app)
as of 2026-11.

## Listing name

Private Docs Login

(Maximum 255 characters.)

## Very short description

OpenID Connect sign-in for private documentation sites

- 54 characters (GitHub recommends 40-80).
- Sentence case, no ending punctuation, does not repeat the app name, not a call to action.

## Introductory description

Private Docs Login lets an organization install one GitHub App so members can sign in to that organization's private documentation through OpenID Connect.

- Begins with the app name, active voice.
- About 163 characters (GitHub recommends 150-250 for this required field).

## Detailed description

Paste the Markdown below into the optional detailed description (GitHub's limit is
1,000 characters; this block is well under that). Value-proposition titles are
level-three headings, sentence case, no ending punctuation.

```markdown
### Install once per organization

An organization owner installs the published GitHub App. Members can then sign in to that organization's private documentation. The token names only organizations that have installed the app, so one published app can serve many organizations without mixing access.

### Works with Cloudflare Access

Add the issuer as a generic OpenID Connect identity provider. Point Access at the authorize, token, and JWKS URLs, request the openid scope, and allow access when the groups claim contains a value such as github:github.com:<org>.

### Requests members and email, read only

The app asks for Organization members (read) and Account email addresses (read), and no repository access. Customer documentation URLs are not entered on the GitHub App. Each documentation site is a client of the issuer.

### GitLab groups can opt in too

A GitLab group opts in by inviting a configured user, because GitLab does not install apps the way GitHub does. The same issuer names that group in the token.
```

## Feature bullets (for screenshots, feature card captions, or a README blurb)

- One published GitHub App; each organization opts in by installing it.
- OpenID Connect issuer with authorization-code flow, RS256, and optional PKCE S256.
- Groups claim values such as `github:github.com:<org>` and `gitlab:gitlab.com:<group-path>`.
- Cloudflare Access is a supported client (generic OIDC), not a required host.
- No repository permissions. Organization members (read) and Account email addresses (read) are the only GitHub permissions.
- A documentation site is registered with the issuer (client id, secret, redirect URLs). Those URLs are not GitHub App callbacks.

## Pricing

**Proposed plan:** Free.

Confirm before submitting. A Marketplace listing must specify at least one pricing
plan. If a paid plan is ever offered outside Marketplace, GitHub's rules require a
paid plan on the Marketplace listing once the free listing meets paid-app
requirements. This draft assumes a free listing only.

**Listing requirement to verify in the product:** GitHub requires Marketplace
listings (including free apps) to handle Marketplace purchase and cancellation
webhook events. The current `private-docs-login` code does not implement those
hooks. Do not submit the listing until that requirement is met or waived.

## Categories

- **Primary (proposed):** Security — member-gated access to private documentation.
- **Secondary (proposed):** Utilities — a focused sign-in helper rather than a code-scanning tool.

Confirm both names in the listing UI. GitHub allows one primary category and an
optional secondary. There is no dedicated "identity" category.

Supported languages: leave blank. This app is not language-specific.

## Required permissions explanation

The manifest requests two read permissions. Use this text in the Marketplace
"permissions requested" explanation (and on the app's GitHub App settings page if
GitHub shows a justification field):

**Organization permissions: Members (read).**  
The issuer uses this permission to see which organizations have installed the app
and to include those organizations (and, when scoped to a team, GitHub teams inside
installed organizations) in the ID token when a member signs in to private
documentation. The app does not read, write, or administer repositories. It does
not request webhook events or organization administration.

**Account permissions: Email addresses (read).**  
The issuer reads the signed-in user's verified primary email address so relying
parties such as Cloudflare Access can identify the reader. Other addresses on the
account are not sent.

## URLs (placeholders)

Required for a listing:

| Field | Value until confirmed |
| --- | --- |
| Customer support URL | `{issuer}` or a dedicated support page (required; must resolve) |
| Privacy policy URL | **Required and currently unset.** A privacy policy page must exist before the listing can be submitted. |
| Documentation URL (optional) | `https://docs.devcentr.org/tools/private-docs-login/` (product docs already published). Also `https://docs.devcentr.org/general-knowledge/reference/private-docs-login/` once that draft page is published. |
| Company URL (optional) | `https://devcentr.org` (confirm) |
| Status URL (optional) | unset |
| Installation URL | Skip. This field is for OAuth apps only. GitHub Apps use the app's Setup URL, which the issuer serves at `{issuer}/github/setup`. |

Public install URL, once the slug exists: `https://github.com/apps/<app-slug>` and
`https://github.com/apps/<app-slug>/installations/new`.

## Assets still needed (not in this draft)

GitHub will not accept the listing without these:

- Logo: at least 200 x 200 pixels, square, preferably transparent background, no wordmark.
- Badge background color to match the logo.
- Feature card background: 965 x 482 pixels, plus a text color for the app name.
- Up to five screenshots, at least 1200 pixels wide, identical aspect ratio. Captions
  should be short. Suggested shots, once the app is live: the GitHub install screen,
  the issuer setup page, the Access generic OIDC form with the placeholder fields
  filled by the real issuer, and a policy rule on the groups claim.

## Contact

Support contact and publisher identity should match the DevCentr-owned app, once
the app is registered. Do not invent an address here.
