/** Запрашиваем доступ к буферу прямо в обработчике клика, пока WebKit
 * сохраняет активацию пользователя. Данные выдаёт проверенная команда IPC. */
export async function copyFromCommand(source: Promise<string>): Promise<void> {
  const clipboard = navigator.clipboard;
  if (clipboard?.write && typeof ClipboardItem !== "undefined") {
    const data = source.then((text) => new Blob([text], { type: "text/plain" }));
    await clipboard.write([new ClipboardItem({ "text/plain": data })]);
    return;
  }
  const text = await source;
  await clipboard.writeText(text);
}
