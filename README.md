<p align="center">
  <img src="prefs/Resources/icon@3x.png" width="72" height="72" alt="">
</p>

<h1 align="center">Antumbra</h1>

<p align="center">
  <strong>English</strong> &nbsp;·&nbsp; <a href="README.ru.md" lang="ru">Русский</a>
</p>

<p align="center">
  <a href="https://hfedorovskyi.github.io/antumbra/">Sileo / Zebra Repo</a> &nbsp; · &nbsp;
  <a href="https://github.com/HFedorovskyi/antumbra/releases">Releases</a> &nbsp; · &nbsp;
  <a href="https://github.com/HFedorovskyi/antumbra/issues">Issues</a> &nbsp; · &nbsp;
  <a href="#credits">Credits</a>
</p>

Antumbra is an iOS tweak that changes how apps detect a jailbreak. You’ll find global preferences and individual app settings under **Settings → Antumbra**.

<p align="center">
  <sub>Version 5.1.12 &nbsp; · &nbsp; iOS 15–18 &nbsp; · &nbsp; <code>me.fedorovskyi.antumbra</code></sub>
</p>

## Inside Settings

| Screen | What you’ll find |
| :--- | :--- |
| **Antumbra** | The main switch, default settings and diagnostic tools. |
| **Applications** | A list of installed apps. Search by display name or bundle ID. |
| **App details** | The selected app’s preferences and status. The screen title shows which app you’re viewing. |

## Questions about Settings

<details>
<summary><strong>What does a diagnostic report contain?</strong></summary>

The report includes the device model, iOS version, local file paths, saved preferences and status information for individual apps. If you’re reporting a layout issue, a cropped screenshot or a short description is usually enough.

</details>

<details>
<summary><strong>Does a test result apply to my device?</strong></summary>

Verified builds are tested on rootless Dopamine (iOS 15–18, including iPhone 11 on iOS 18.6.2). Include the iPhone model, iOS version, and Antumbra version on your own device when reporting a difference.

</details>

## Report an interface issue

Check [existing reports](https://github.com/HFedorovskyi/antumbra/issues?q=is%3Aissue%20in%3Atitle%20Settings) for the same symptom. If you open a new issue, mention whether you used the **Back** button or swiped from the edge. Include whether the keyboard was open and what happened to your search and scroll position.

<details>
<summary><strong>Example report</strong> · Returning from app details</summary>

> **Steps** — I opened Applications, searched for an app and tapped its row while the keyboard was visible. On the next screen, I tapped Back.
>
> **Expected** — I should return to the same filtered list.
>
> **Observed** — The list returned to the top and the search field was empty.
>
> **Frequency** — Twice in three attempts.

Include your iPhone model, iOS version and installed Antumbra version with the steps.

</details>

> [!IMPORTANT]
> GitHub issues are public. **Export Diagnostic Report** can include app names, bundle IDs, file paths and custom settings. Share only the relevant excerpt after removing personal details.

[Report a Settings issue →](https://github.com/HFedorovskyi/antumbra/issues/new?template=settings-en.yml)

## Credits

Hryhorii Fedorovskyi maintains Antumbra. The 4.x series was based on **Shadow** by jjolano. The 5.x series includes components from **Dopamine** by Lars Fröder (opa334).

[BSD 3-Clause](LICENSE) &nbsp; · &nbsp; [Component credits and MIT license](NOTICE)
