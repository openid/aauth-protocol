# AAuth Protocol 1.0

This repository contains the AAuth Protocol 1.0 draft specification.

## Overview

This specification defines the AAuth authorization protocol for agent-to-resource authorization and identity claim retrieval. It supports five resource access modes: agent identity, resource-managed (two-party), person identity, PS authorization (three-party), and federated authorization (four-party), with agent governance as an orthogonal layer. It builds on OpenID Signature Keys for HTTP Message Signatures and key discovery.

## Status

This document is being worked on by the OpenID Foundation AAuth Working Group. It was contributed as [draft-hardt-oauth-aauth-protocol-11](https://datatracker.ietf.org/doc/draft-hardt-oauth-aauth-protocol/11/).

The latest published draft is at [https://openid.net/specs/aauth-protocol-1_0.html](https://openid.net/specs/aauth-protocol-1_0.html).

## Builds

You can view the latest editors' draft at [https://openid.github.io/aauth-protocol/main.html](https://openid.github.io/aauth-protocol/main.html).

Previews for each branch of this project are automatically built and published at the URL https://openid.github.io/aauth-protocol/$branchname.html.
Previews for branches associated with pending Pull Requests are accessible using this pattern.

To build locally, install [mmark](https://github.com/mmarkdown/mmark) and [xml2rfc](https://pypi.org/project/xml2rfc/), then run `make`.

## Contributing

Please read [CONTRIBUTING.md](CONTRIBUTING.md) to learn how to contribute to this project.

The working group is agent native. See [AI Assistance](CONTRIBUTING.md#ai-assistance) for how AI tools and agents may be used in meetings, on the mailing list, and on GitHub.

## Contact

For further information and to get involved, please visit the [OpenID Foundation AAuth Working Group website](https://openid.net/wg/aauth/) and the [working group repository](https://github.com/openid/aauth).
