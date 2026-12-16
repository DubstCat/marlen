# Deep static analysis Evidence

`artifacts/static/<sha256>/deep-analysis.json` объединяет производные данные REA/Ghidra. Он не заменяет исходные provider Evidence и не описывает выполнение.

Поля, используемые в отчёте:

- `provider`: REA/Ghidra provider и версия;
- `target_sha256`: анализируемый derived PE, не только исходный ZIP;
- `unpacker`: подтверждённый UPX/Inno Setup/other tool или `not_packed`/`unsupported`;
- `packing`: конкретный packer/compression evidence;
- `payload`: извлечённые компоненты/назначение, если установлено;
- `algorithm`: подтверждённый кодом алгоритм;
- `key_schedule`: KDF/IV/nonce/key expansion, если установлено;
- `key_material`: embedded key/secret, если реально присутствует и подтверждён адресами/байтами;
- `addresses`: функции и ссылки, подтверждающие algorithm/key;
- `functions`: выбранные pseudocode/assembly Evidence;
- `imports`, `certificates`, `resources`: структурированные PE facts;
- `evidence`: ссылки на provider Evidence IDs и локальные derived files.

Значения `EncryptionKDFSalt`, `RandomXorStartOffset` и похожие строки не заполняют алгоритм автоматически. Для них нужны xrefs/decompile. `UPX` — compression, а не encryption с ключом. При отсутствии доказательств поля остаются пустыми: отчёт не выдумывает алгоритм или ключ.

Derived PE/unpacked files и документы OLE/RTF/PDF хранятся как read-only `.bin` с отдельными SHA-256 и provenance. REA/Ghidra и статические OLE-парсеры используют их только как данные. Никакой member не исполняется.
