# Script chạy tự động kiểm thử toàn bộ Phần 1 (Tuần 1 - Tuần 4)
# Tác giả: Minh

$PYTHON_EXE = "C:\Users\ADMIN\AppData\Local\Programs\Python\Python312\python.exe"

Write-Host "==========================================================" -ForegroundColor Cyan
Write-Host " [NCKH PHISHING URL DETECTION] KIỂM THỬ TỰ ĐỘNG PHẦN 1 " -ForegroundColor Cyan
Write-Host "==========================================================" -ForegroundColor Cyan

# 1. Chạy Audit Dữ liệu Homograph (Nhiệm vụ T13)
Write-Host "`n>>> [1/2] Đang chạy Audit dữ liệu Homograph (T13)..." -ForegroundColor Yellow
& $PYTHON_EXE src/data/audit_homograph.py --sample --out reports/homograph_audit_report.md
if ($LASTEXITCODE -ne 0) {
    Write-Host "Lỗi khi chạy Audit Homograph!" -ForegroundColor Red
    exit 1
}

# 2. Chạy 20 Unit Test Đặc trưng Unicode UTS #39 (Nhiệm vụ T14)
Write-Host "`n>>> [2/2] Đang chạy kiểm thử 20 URL mẫu UTS #39 Confusables (T14)..." -ForegroundColor Yellow
& $PYTHON_EXE tests/test_unicode_features.py
if ($LASTEXITCODE -ne 0) {
    Write-Host "Lỗi kiểm thử đặc trưng Unicode!" -ForegroundColor Red
    exit 1
}

Write-Host "`n==========================================================" -ForegroundColor Green
Write-Host " [HOÀN TẤT] TOÀN BỘ CÔNG VIỆC PHẦN 1 CỦA MINH ĐẠT CHUẨN! " -ForegroundColor Green
Write-Host " File báo cáo audit đã tạo tại: reports/homograph_audit_report.md" -ForegroundColor Green
Write-Host "==========================================================" -ForegroundColor Green
