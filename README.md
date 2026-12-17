# Windows Baseline Audit Toolkit

Công cụ audit security baseline cho máy Windows. Script thực hiện:

1. Chụp lại cấu hình Group Policy (GPO) hiện tại của máy ra file `.PolicyRules` và chạy remediate.
2. Kiểm tra các công cụ bảo mật bắt buộc có được cài và cấu hình đúng không: **MDE, Wazuh agent, Sysmon, ghi log lệnh/PowerShell**.
3. (Tùy chọn) tự động áp baseline bảo mật (GPO mẫu) vào máy bằng LGPO.

Có 2 phiên bản script:

| Script | Baseline lấy từ đâu |
|---|---|
| `ApplyBaselinev2.ps1` (**khuyến nghị**) | Tự đọc gói Microsoft Security Baseline trong `baseline_template\` và tự nhận các mode (client domain-joined / non-domain, server member / non-domain / DC). Cấu hình riêng của tổ chức đặt trong `deltas\`. **Không** cần dựng sẵn file `.PolicyRules` cho từng role. |
| `Apply-Baseline.ps1` (cũ) | Chọn một file `.PolicyRules` dựng sẵn trong `policy_rules\` |

Hai script có cùng quy trình (lần đầu → tự sửa → `--recheck`) và cùng định dạng file kết quả. Phần dưới mô tả `Apply-Baseline.ps1`; các điểm khác của v2 nằm ở mục [ApplyBaselinev2.ps1](#applybaselinev2ps1).

## Quy trình audit đầy đủ

Một lượt audit thường gồm 3 bước: **chạy lần đầu → tự sửa các lỗi tìm thấy → chạy lại để xác nhận (recheck)**.

### Bước 1 — Chạy audit lần đầu

```powershell
.\Apply-Baseline.ps1
```

Script sẽ hỏi lần lượt:

- Mã nhân viên
- IP của máy
- Chọn 1 file baseline `.PolicyRules` trong `policy_rules\` (dùng nếu muốn áp ở bước 3)

Sau đó tự động chạy, không cần thao tác gì thêm ngoài xác nhận:

| Bước | Việc làm | Kết quả |
|---|---|---|
| [1] SNAPSHOT | Chụp cấu hình GPO hiện tại của máy | `pre_<BASE>.PolicyRules` |
| [2] CHECK | Kiểm tra MDE / Wazuh / Sysmon / ghi log | `pre_scriptcheck_<BASE>.txt` |
| [3] REMEDIATE | Hỏi **y/N** — nếu chọn `y`, áp dụng baseline đã chọn bằng LGPO | `lgpo.out` (thành công) + `lgpo.err` (lỗi nếu có) |

Toàn bộ kết quả nằm trong folder mới tạo: `audit_<hostname>_<ip>_<timestamp>_<mã nhân viên>\`.

### Bước 2 — Xử lý các lỗi tìm thấy

Mở file `pre_scriptcheck_<BASE>.txt`, tìm các dòng `FAIL` để biết các cấu hình chưa đáp ứng tiêu chuẩn baseline. Ví dụ thường gặp:

- Chưa onboard MDE, hoặc real-time protection / tamper protection đang tắt.
- Chưa cài Wazuh agent, hoặc Wazuh chưa trỏ đúng manager / chưa thu thập đúng log.
- Chưa cài Sysmon, hoặc Sysmon đang bật nhưng thiếu ghi log một số sự kiện.
- Chưa bật audit ghi log tạo tiến trình (process creation) hoặc PowerShell logging.

### Bước 3 — Chạy lại để xác nhận (recheck)

Sau khi đã sửa xong, chạy lại với cờ `--recheck` (hoặc `-Recheck`):

```powershell
.\Apply-Baseline.ps1 --recheck
```

- Script liệt kê các folder `audit_*` đã tạo trước đó — chọn đúng folder vừa audit ở Bước 1.
- Sinh 2 file mới **trong đúng folder cũ**: `post_<BASE>.PolicyRules`, `post_scriptcheck_<BASE>.txt`. Nếu chạy `--recheck` nhiều lần, 2 file này sẽ bị ghi đè bằng kết quả mới nhất.

## Giải thích các file kết quả

| File | Ý nghĩa |
|---|---|
| `pre_<BASE>.PolicyRules` | Snapshot cấu hình GPO **trước** khi áp baseline |
| `pre_scriptcheck_<BASE>.txt` | Kết quả kiểm tra MDE/Wazuh/Sysmon/ghi log **trước** khi sửa |
| `post_<BASE>.PolicyRules` | Snapshot cấu hình GPO sau khi recheck |
| `post_scriptcheck_<BASE>.txt` | Kết quả kiểm tra security stack sau khi recheck |
| `lgpo.out` | Log các setting LGPO áp thành công (chỉ có nếu chọn remediate ở Bước 1) |
| `lgpo.err` | Log lỗi khi áp LGPO, nếu có |

Nếu chỉ chạy audit mà không remediate và không recheck, folder chỉ có 2 file `pre_*`.

Muốn so sánh trước/sau, mở **Policy Analyzer** (`PolicyAnalyzer\PolicyAnalyzer.exe`) → Add cả 2 file `.PolicyRules` → View/Compare.

Trong file `.txt`, mỗi dòng kiểm tra có 1 trong 4 trạng thái:

- **PASS** — đạt
- **FAIL** — chưa đạt, cần xử lý
- **WARN** — đạt một phần, cần lưu ý thêm
- **SKIP** — không áp dụng hoặc không kiểm tra được

Cuối file có phần **TỔNG KẾT** (`SUMMARY`) đếm số lượng từng loại và liệt kê lại toàn bộ mục `FAIL` để dễ tra cứu nhanh.

## ApplyBaselinev2.ps1

```powershell
.\ApplyBaselinev2.ps1 -List          # xem gói / mode / GPO / delta mà script nhận ra (không thay đổi gì, không cần admin)
.\ApplyBaselinev2.ps1                # audit lần đầu
.\ApplyBaselinev2.ps1 --recheck      # xác nhận sau khi sửa
.\ApplyBaselinev2.ps1 -Export        # CHỈ xuất baseline tham chiếu ra exports\ (không cần admin, không đổi máy)
.\ApplyBaselinev2.ps1 -Export -All   # xuất mọi tổ hợp gói x mode trong 1 lần chạy
# Chạy không cần menu:
.\ApplyBaselinev2.ps1 -Baseline "Windows Server-2022-Security-Baseline" -Mode server-nondomain -Exclude 'Credential Guard'
```

**Chọn gói và mode.** Script quét `baseline_template\` và đọc tên GPO trong `Backup.xml`, từ đó suy ra mode theo quy ước đặt tên của Microsoft:

| Mode | GPO được áp |
|---|---|
| `client-domain` / `client-nondomain` | Toàn bộ GPO của gói client |
| `server-member` / `server-nondomain` | GPO server, **trừ** GPO có tên chứa `Domain Controller` |
| `server-dc` | GPO server, **trừ** GPO có tên chứa `Member Server` |

Kết quả trùng với `Baseline-LocalInstall.ps1` của Microsoft. Script tự **gợi ý** gói khớp với OS của máy và mode khớp với vai trò (`DomainRole`) của máy. Nếu bạn chọn khác gợi ý, script cảnh báo và hỏi xác nhận. Khi được hỏi, có thể bỏ bớt GPO bằng từ khoá (ví dụ `Credential Guard`, `BitLocker`). Với gói đặt tên khác thường, thêm file `baseline.psd1` vào thư mục gói để khai báo tay:

```powershell
@{ Modes = @{ 'server-member' = @('MSFT ... - Member Server', 'MSFT ... - Domain Security'); ... } }
```

**Delta.** Các cấu hình khác baseline đặt trong `deltas\` (xem [deltas/README.md](deltas/README.md)). Script áp chúng **sau** GPO của Microsoft. Với mode `*-nondomain`, script tự áp thêm `DeltaForNonDomainJoined` có sẵn trong gói Microsoft. Khi có baseline mới: chép gói vào `baseline_template\`, chạy `-List`, rồi audit như bình thường. Delta cũ được dùng tiếp.

**Remediate.** Tương tự script của Microsoft: `LGPO /e …` (client side extensions) → `LGPO /g` từng GPO → các delta (`/t`, `/s`, `/a`) → `gpupdate /force`. Trên **domain controller** script không remediate (Microsoft cũng chặn việc này). DC cần được import GPO qua AD.

### Chế độ `-Export` — chỉ xuất baseline tham chiếu

`-Export` chỉ gộp **GPO của Microsoft + delta** thành một file `.PolicyRules` rồi dừng. Không hỏi mã nhân viên / IP, không tạo folder `audit_*`, không chụp snapshot, không chạy script check, **không remediate**.

```powershell
.\ApplyBaselinev2.ps1 -Export                                              # chọn gói + mode qua menu
.\ApplyBaselinev2.ps1 -Export -All                                         # tất cả tổ hợp
.\ApplyBaselinev2.ps1 -Export -All -Baseline WindowsServer2022 -Mode server-dc   # 1 file, không hỏi gì
.\ApplyBaselinev2.ps1 -Export -All -OutDir D:\refs                         # đổi thư mục đích
```

Kết quả trong `exports\` (đặt tên theo gói + mode, **không có timestamp** → chạy lại là ghi đè, dễ `diff`):

| File | Nội dung |
|---|---|
| `<gói>_<mode>.PolicyRules` | baseline tham chiếu, mở bằng Policy Analyzer |
| `<gói>_<mode>_delta_report.txt` | từng mục delta với trạng thái `OVERRIDE` / `REMOVE` / `NEW` / `REDUNDANT` / `ERROR` |

Vì chỉ đọc file trong `baseline_template\` và `deltas\`, chế độ này **không cần quyền Administrator** và **không cần `LGPO.exe`** (chỉ cần `GPO2PolicyRules.exe`). Do đó xuất được baseline cho OS/vai trò **khác** máy đang chạy — ví dụ xuất `server-dc` từ một máy Windows 11 — nên các cảnh báo lệch OS/vai trò bị bỏ qua.

> Thư mục `exports\` đang bị `.gitignore` bỏ qua. Thêm dòng `!/exports/` nếu muốn commit các file tham chiếu để theo dõi thay đổi qua git.

**File kết quả thêm so với bản cũ** (chỉ tạo ở lần chạy đầu):

| File | Ý nghĩa |
|---|---|
| `baseline_<BASE>.PolicyRules` | Baseline tham chiếu = GPO của mode đã chọn + delta, không có conflict. Mở cùng `pre_*` / `post_*` trong Policy Analyzer để so sánh |
| `delta_report_<BASE>.txt` | Từng mục delta so với baseline: `OVERRIDE` / `REMOVE` / `NEW` / `REDUNDANT` / `INFO` / `ERROR` |

Report `*_scriptcheck_*.txt` có thêm 2 dòng header là `Baseline` và `Mode`. Thư mục `policy_rules\` không còn cần cho v2.

## Export-GpoBackup.ps1 — xuất bộ GPO để import vào domain

`ApplyBaselinev2.ps1` áp baseline ở **local**. Để đưa baseline vào **domain**, GPMC chỉ nhận **GPO backup folder**, không nhận file `.PolicyRules`. Script này đóng gói một thư mục duy nhất chứa **đủ mọi GPO cần import cho đúng role**:

- các GPO baseline của Microsoft thuộc role đó, **copy nguyên vẹn** từ `baseline_template\<gói>\GPOs\`;
- **GPO delta** của tổ chức, build từ `deltas\`;
- `manifest.xml` sinh lại cho đúng tập GPO có trong thư mục → GPMC *Import Settings* liệt kê đầy đủ;
- `Import-AllGpos.ps1` — import tất cả, đúng thứ tự, trong một lệnh.

Bộ GPO của từng role được chọn bằng **đúng logic của `ApplyBaselinev2.ps1`**, nên bộ GPO import vào domain **giống** bộ GPO áp ở local.

```powershell
.\Export-GpoBackup.ps1 -List                                   # xem GPO + delta theo từng role
.\Export-GpoBackup.ps1                                         # chọn gói + role qua menu
.\Export-GpoBackup.ps1 -Baseline WindowsServer2022 -Mode server-dc
.\Export-GpoBackup.ps1 -All                                    # mọi gói x role domain
.\Export-GpoBackup.ps1 -Mode server-dc -Exclude 'Credential Guard','BitLocker'
.\Export-GpoBackup.ps1 -Mode server-dc -DeltaOnly              # chỉ GPO delta, không copy GPO Microsoft
```

Kết quả trong `exports\gpo\<gói>_<mode>\`:

| Mục | Nội dung |
|---|---|
| `{GUID}\` (nhiều) | GPO baseline của Microsoft, copy **byte-for-byte**, không sửa gì |
| `{GUID}\` (một) | GPO delta: `registry.pol`, `GptTmpl.inf`, `audit.csv` + `Backup.xml` / `bkupInfo.xml` |
| `manifest.xml` | danh mục backup cho GPMC, phủ đúng tập `{GUID}` có mặt |
| `Import-AllGpos.ps1` | import tất cả (có `-WhatIf`), baseline trước, delta **cuối cùng** |
| `BUILD-INFO.txt` | nguồn delta, payload, kết quả self-check, hướng dẫn import |

Chỉ hỗ trợ mode **domain-joined** (`client-domain`, `server-member`, `server-dc`); các mode `*-nondomain` bị từ chối vì domain GPO chỉ tới máy đã join domain.

Sau khi import, **link GPO delta ở Link Order 1** (ưu tiên cao nhất) để nó ghi đè baseline — giống thứ tự áp ở local.

> **Bắt buộc kiểm tra trước khi dùng thật.** `registry.pol` do `LGPO.exe` của Microsoft sinh (script tự kiểm lại bằng `LGPO /parse`), nhưng `Backup.xml` / `GptTmpl.inf` / `audit.csv` / `manifest.xml` do script này sinh. Một `Backup.xml` sai **không báo lỗi khi import** — GPMC báo thành công rồi **âm thầm bỏ setting**. Vì vậy luôn import GPO delta vào một GPO rác trong domain test trước, chạy `Get-GPOReport … -ReportType Html` và đối chiếu từng setting với `exports\<gói>_<mode>_delta_report.txt`. Các GPO baseline không cần bước này: chúng là file của Microsoft, copy nguyên vẹn.

Script **không đọc và không sửa** policy của máy đang chạy, và **không cần quyền Administrator** (chỉ cần `LGPO.exe` trong `.\LGPO\`).

## Lưu trữ

Nén và lưu trữ folder output `audit_<BASE>/` để phục vụ hậu kiểm.
