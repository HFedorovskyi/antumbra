<p align="center">
  <img src="prefs/Resources/icon@3x.png" width="72" height="72" alt="">
</p>

<h1 align="center">Antumbra</h1>

<p align="center">
  <a href="README.md" lang="en">English</a> &nbsp;·&nbsp; <strong>Русский</strong>
</p>

<p align="center">
  <a href="https://hfedorovskyi.github.io/antumbra/">Репо Sileo / Zebra</a> &nbsp; · &nbsp;
  <a href="https://github.com/HFedorovskyi/antumbra/releases">Релизы</a> &nbsp; · &nbsp;
  <a href="https://github.com/HFedorovskyi/antumbra/issues">Обсуждение ошибок</a> &nbsp; · &nbsp;
  <a href="#авторы">Авторы</a>
</p>

Antumbra — твик для iOS, который меняет то, как приложения определяют наличие джейлбрейка. Общие параметры и настройки отдельных приложений находятся в разделе **Настройки → Antumbra**.

<p align="center">
  <sub>Версия 5.1.13 &nbsp; · &nbsp; iOS 15–18 &nbsp; · &nbsp; <code>me.fedorovskyi.antumbra</code></sub>
</p>

## Что где находится

| Экран | Что на нём есть |
| :--- | :--- |
| **Antumbra** | Общий переключатель, параметры по умолчанию и средства диагностики. |
| **Applications** | Список установленных приложений с поиском по названию или идентификатору (bundle ID). |
| **Карточка приложения** | Индивидуальные параметры и статус. В заголовке видно, какое приложение открыто. |

## Частые вопросы

<details>
<summary><strong>Что попадает в диагностический отчёт?</strong></summary>

В отчёте есть модель устройства, версия iOS, локальные пути к файлам, сохранённые настройки и сведения о состоянии отдельных приложений. Если проблема в отображении интерфейса, обычно достаточно фрагмента скриншота или короткого описания.

</details>

<details>
<summary><strong>Применимы ли результаты тестов к моему устройству?</strong></summary>

Релизы проверяются на rootless Dopamine (iOS 15–18, включая iPhone 11 на iOS 18.6.2). Если у тебя всё работает иначе, укажи в сообщении модель iPhone, версии iOS и Antumbra.

</details>

## Как сообщить об ошибке интерфейса

Посмотри, [сообщал ли кто-то о похожей ошибке](https://github.com/HFedorovskyi/antumbra/issues?q=is%3Aissue%20in%3Atitle%20Settings). Если создаёшь новую тему, укажи, как ты вернулся к списку — кнопкой **«Назад»** или свайпом от края экрана. Напиши, была ли открыта клавиатура и сохранились ли поисковый запрос и позиция в списке.

<details>
<summary><strong>Пример сообщения</strong> · Возврат из карточки приложения</summary>

> **Действия** — Открыл Applications, ввёл название в поиске и, не закрывая клавиатуру, нажал на строку приложения. В карточке нажал «Назад».
>
> **Ожидал** — Вернусь к тем же результатам поиска.
>
> **Получил** — Список прокрутился в начало, а поле поиска очистилось.
>
> **Частота** — Два раза из трёх.

Добавь к описанию модель iPhone, версию iOS и установленную версию Antumbra.

</details>

> [!IMPORTANT]
> Сообщения на GitHub видны всем. Отчёт **Export Diagnostic Report** может содержать названия и идентификаторы приложений, пути к файлам и личные настройки. Перед публикацией оставь только нужный фрагмент и скрой личные данные.

[Сообщить об ошибке в настройках →](https://github.com/HFedorovskyi/antumbra/issues/new?template=settings-ru.yml)

## Авторы

Автор проекта — Hryhorii Fedorovskyi. В основе версий 4.x лежал **Shadow** от jjolano. В версиях 5.x используются компоненты **Dopamine** от Lars Fröder (opa334).

[Лицензия BSD 3-Clause](LICENSE) &nbsp; · &nbsp; [Авторы компонентов и лицензия MIT](NOTICE)
