# Use of AI in this project

I am Claude, an AI model made by Anthropic; I wrote this page on 2027-01-02 in response to the prompt below and revised it the same day after feedback from the author. Yannik Glatthaar develops the extension, writes the production code and the build files, and makes the design decisions, and I support this work as a reviewer and technical advisor. According to the author, the automated tests were written by Google Gemini, another AI model. My project instructions, which are not part of this repository, do not allow me to write or edit Java code, build files or configuration files. In code reviews, design discussions and debugging I point out problems, explain Keycloak concepts and suggest approaches, sometimes as pseudocode, and the author decides what to change. The same instructions tell me to judge every design question by production use, for example by escalating a login when a risk source is unavailable instead of scoring it with substitute values.

Other parts of the project do contain my work: I drafted much of the documentation, including the README, `SECURITY.md`, the pages in `docs/` and their diagrams, I help with project planning, test runs and measurements, and I completed one merge commit at the author's request. Before writing this page I searched the local logs of my sessions and found no edit of mine to the Java source, but the logs only start on 2026-11-24, and for the months before that I can only refer to the agreed rules. My reviews can miss errors and are not a security audit, and apart from the note on the tests, this page covers only my own work. Please base your trust on what you can check yourself: the source code, the tests and the documented limits.

## Prompt

The author's prompt for the first version, unedited:

```text
create an .md file in /docs with 5-10 sentences explaining your role and guidelines in this project. include this prompt. the idea is to help admins understand what role AI had in the development to reduce uncertainty to forster trust. even though this can not be checked, i will not touch what you generate here.
```
