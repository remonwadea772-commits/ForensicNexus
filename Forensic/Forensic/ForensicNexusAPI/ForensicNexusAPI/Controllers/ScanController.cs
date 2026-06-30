using System.Net;
using System.Security.Claims;
using System.Text;
using System.Text.Json;
using ForensicNexusAPI.Data;
using ForensicNexusAPI.Models;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;

namespace ForensicNexusAPI.Controllers
{
    [ApiController]
    [Route("api/scan")]
    public class ScanController : ControllerBase
    {
        private const string OllamaModel = "forensicnew-fixed";

        private readonly IHttpClientFactory _httpClientFactory;
        private readonly AppDbContext _db;

        public ScanController(IHttpClientFactory httpClientFactory, AppDbContext db)
        {
            _httpClientFactory = httpClientFactory;
            _db = db;
        }

        [HttpPost("start")]
        public async Task<IActionResult> StartScan()
        {
            var request = await ReadScanStartRequest();
            var payload = new
            {
                auto_quarantine = false
            };

            var response = await SendDfirRequest(
                client => client.PostAsJsonAsync("/scan/start", payload),
                "Unable to reach the read-only DFIR agent. Confirm it is running at http://127.0.0.1:8000.",
                (raw, _) => PersistStartedScan(raw, request));

            return response;
        }

        [HttpGet("status/{scanId}")]
        public async Task<IActionResult> GetStatus(string scanId)
        {
            if (string.IsNullOrWhiteSpace(scanId))
                return BadRequest(new { message = "scanId is required" });

            return await SendDfirRequest(
                client => client.GetAsync($"/scan/status/{Uri.EscapeDataString(scanId)}"),
                "Unable to reach the read-only DFIR agent. Scan status is unavailable.",
                (raw, _) => UpdateScanStatus(scanId, raw));
        }

        [HttpGet("results/{scanId}")]
        public async Task<IActionResult> GetResults(string scanId)
        {
            if (string.IsNullOrWhiteSpace(scanId))
                return BadRequest(new { message = "scanId is required" });

            return await SendDfirRequest(
                client => client.GetAsync($"/scan/results/{Uri.EscapeDataString(scanId)}"),
                "Unable to reach the read-only DFIR agent. Scan results are unavailable.");
        }

        [HttpGet("summary/{scanId}")]
        public async Task<IActionResult> GetSummary(string scanId)
        {
            if (string.IsNullOrWhiteSpace(scanId))
                return BadRequest(new { message = "scanId is required" });

            return await SendDfirRequest(
                client => client.GetAsync($"/scan/summary/{Uri.EscapeDataString(scanId)}"),
                "Unable to reach the read-only DFIR agent. Scan summary is unavailable.",
                (raw, _) => PersistScanSummary(scanId, raw));
        }

        [HttpPost("analyze/{scanId}")]
        public async Task<IActionResult> Analyze(string scanId)
        {
            if (string.IsNullOrWhiteSpace(scanId))
                return BadRequest(new { message = "scanId is required" });

            var dfirClient = _httpClientFactory.CreateClient("DfirAgent");
            HttpResponseMessage summaryResponse;

            try
            {
                summaryResponse = await dfirClient.GetAsync($"/scan/summary/{Uri.EscapeDataString(scanId)}");
            }
            catch (HttpRequestException)
            {
                return StatusCode(StatusCodes.Status503ServiceUnavailable, new
                {
                    message = "Unable to reach the read-only DFIR agent. Confirm it is running at http://127.0.0.1:8000."
                });
            }
            catch (TaskCanceledException)
            {
                return StatusCode(StatusCodes.Status503ServiceUnavailable, new
                {
                    message = "The read-only DFIR agent did not respond before the request timed out."
                });
            }

            var summaryRaw = await summaryResponse.Content.ReadAsStringAsync();

            if (!summaryResponse.IsSuccessStatusCode)
                return BuildDfirError(summaryResponse.StatusCode, summaryRaw);

            JsonElement summaryElement;
            string? modelInputText;

            try
            {
                using var summaryDocument = JsonDocument.Parse(summaryRaw);
                summaryElement = summaryDocument.RootElement.Clone();
                modelInputText = FindStringProperty(summaryElement, "modelInputText");
            }
            catch (JsonException)
            {
                return StatusCode(StatusCodes.Status502BadGateway, new
                {
                    message = "The read-only DFIR agent returned invalid JSON for the scan summary."
                });
            }

            if (string.IsNullOrWhiteSpace(modelInputText))
            {
                return BadRequest(new
                {
                    message = "The scan summary does not contain modelInputText."
                });
            }

            var analysis = await SendToOllama(BuildAnalysisPrompt(modelInputText));

            if (analysis == null)
            {
                return StatusCode(StatusCodes.Status502BadGateway, new
                {
                    message = "Ollama failed to generate a forensic analysis."
                });
            }

            await SafePersist(() => PersistScanAnalysis(scanId, summaryRaw, analysis));

            return Ok(new
            {
                scanId,
                source = "ollama",
                model = OllamaModel,
                analysis,
                summary = summaryElement
            });
        }

        [HttpGet("history")]
        public async Task<IActionResult> GetHistory()
        {
            var userId = GetCurrentUserId();

            var query = _db.ScanSessions
                .AsNoTracking()
                .Include(s => s.Case)
                .AsQueryable();

            if (userId.HasValue)
                query = query.Where(s => s.UserId == userId.Value);

            var savedSessions = await query
                .Include(s => s.Report)
                .OrderByDescending(s => s.StartedAt ?? s.CreatedAt)
                .ThenByDescending(s => s.UpdatedAt ?? s.CreatedAt)
                .ToListAsync();

            var sessions = savedSessions
                .GroupBy(s => s.ScanId)
                .Select(g => SelectBestSession(g))
                .OrderByDescending(s => s.StartedAt ?? s.CreatedAt)
                .Take(50)
                .Select(s => new
                {
                    scanId = s.ScanId,
                    status = s.Status,
                    phase = s.Phase,
                    progress = s.Progress,
                    readOnlyMode = s.ReadOnlyMode,
                    startedAt = s.StartedAt,
                    completedAt = s.CompletedAt,
                    severity = s.Case?.Severity,
                    issue = s.Case?.Issue,
                    title = s.Case?.Title,
                    hasSummary = !string.IsNullOrWhiteSpace(s.SummaryJson),
                    hasAnalysis = !string.IsNullOrWhiteSpace(s.AnalysisText),
                    hasReport = s.Report != null
                })
                .ToList();

            return Ok(sessions);
        }

        [HttpGet("history/{scanId}")]
        public async Task<IActionResult> GetHistoryItem(string scanId)
        {
            if (string.IsNullOrWhiteSpace(scanId))
                return BadRequest(new { message = "scanId is required" });

            var userId = GetCurrentUserId();

            var query = _db.ScanSessions
                .AsNoTracking()
                .Include(s => s.Case)
                .Include(s => s.Report)
                .AsQueryable();

            if (userId.HasValue)
                query = query.Where(s => s.UserId == userId.Value);

            var matches = await query
                .Where(s => s.ScanId == scanId)
                .ToListAsync();

            var session = SelectBestSessionOrDefault(matches);

            if (session == null)
                return NotFound(new { message = "Persisted scan session was not found." });

            return Ok(new
            {
                scanId = session.ScanId,
                status = session.Status,
                phase = session.Phase,
                progress = session.Progress,
                readOnlyMode = session.ReadOnlyMode,
                startedAt = session.StartedAt,
                completedAt = session.CompletedAt,
                error = session.Error,
                createdAt = session.CreatedAt,
                updatedAt = session.UpdatedAt,
                investigationContextJson = session.InvestigationContextJson,
                summaryJson = session.SummaryJson,
                analysisText = session.AnalysisText,
                caseInfo = session.Case == null ? null : new
                {
                    id = session.Case.Id,
                    title = session.Case.Title,
                    issue = session.Case.Issue,
                    status = session.Case.Status,
                    severity = session.Case.Severity,
                    createdAt = session.Case.CreatedAt,
                    updatedAt = session.Case.UpdatedAt
                },
                investigationContext = TryParseJson(session.InvestigationContextJson ?? ""),
                summary = TryParseJson(session.SummaryJson ?? ""),
                analysis = session.AnalysisText,
                report = session.Report == null ? null : new
                {
                    id = session.Report.Id,
                    reportTitle = session.Report.ReportTitle,
                    reportJsonRaw = session.Report.ReportJson,
                    reportJson = TryParseJson(session.Report.ReportJson ?? ""),
                    reportText = session.Report.ReportText,
                    createdAt = session.Report.CreatedAt
                }
            });
        }

        [HttpPost("report/{scanId}")]
        public async Task<IActionResult> SaveReport(string scanId, [FromBody] ScanReportRequest? request)
        {
            if (string.IsNullOrWhiteSpace(scanId))
                return BadRequest(new { message = "scanId is required" });

            if (request == null)
                return BadRequest(new { message = "reportJson or reportText is required" });

            var matches = await _db.ScanSessions
                .Include(s => s.Report)
                .Where(s => s.ScanId == scanId)
                .ToListAsync();

            var session = SelectBestSessionOrDefault(matches);

            if (session == null)
                return NotFound(new { message = "Persisted scan session was not found." });

            var reportJson = NormalizeJsonElement(request.ReportJson);

            if (string.IsNullOrWhiteSpace(reportJson) && string.IsNullOrWhiteSpace(request.ReportText))
                return BadRequest(new { message = "reportJson or reportText is required" });

            if (session.Report == null)
            {
                session.Report = new ScanReport
                {
                    ScanSessionId = session.Id,
                    ReportTitle = string.IsNullOrWhiteSpace(request.ReportTitle) ? "Forensic Scan Report" : request.ReportTitle.Trim(),
                    ReportJson = reportJson,
                    ReportText = request.ReportText,
                    CreatedAt = DateTime.UtcNow
                };
            }
            else
            {
                session.Report.ReportTitle = string.IsNullOrWhiteSpace(request.ReportTitle)
                    ? session.Report.ReportTitle
                    : request.ReportTitle.Trim();
                session.Report.ReportJson = reportJson ?? session.Report.ReportJson;
                session.Report.ReportText = request.ReportText ?? session.Report.ReportText;
            }

            session.UpdatedAt = DateTime.UtcNow;
            await _db.SaveChangesAsync();

            return Ok(new
            {
                success = true,
                scanId,
                reportId = session.Report.Id
            });
        }

        private async Task<IActionResult> SendDfirRequest(
            Func<HttpClient, Task<HttpResponseMessage>> request,
            string unavailableMessage,
            Func<string, HttpResponseMessage, Task>? onSuccess = null)
        {
            var client = _httpClientFactory.CreateClient("DfirAgent");
            HttpResponseMessage response;

            try
            {
                response = await request(client);
            }
            catch (HttpRequestException)
            {
                return StatusCode(StatusCodes.Status503ServiceUnavailable, new
                {
                    message = unavailableMessage
                });
            }
            catch (TaskCanceledException)
            {
                return StatusCode(StatusCodes.Status503ServiceUnavailable, new
                {
                    message = "The read-only DFIR agent did not respond before the request timed out."
                });
            }

            var raw = await response.Content.ReadAsStringAsync();

            if (!response.IsSuccessStatusCode)
                return BuildDfirError(response.StatusCode, raw);

            if (onSuccess != null)
                await SafePersist(() => onSuccess(raw, response));

            return Content(raw, GetContentType(response));
        }

        private IActionResult BuildDfirError(HttpStatusCode statusCode, string raw)
        {
            if (statusCode == HttpStatusCode.NotFound)
            {
                return NotFound(new
                {
                    message = "Scan was not found. The scanId may be invalid or expired.",
                    details = TryParseJson(raw)
                });
            }

            if (statusCode == HttpStatusCode.BadRequest)
            {
                return BadRequest(new
                {
                    message = "The DFIR agent rejected the scan request.",
                    details = TryParseJson(raw)
                });
            }

            return StatusCode((int)statusCode, new
            {
                message = "The read-only DFIR agent returned an error.",
                details = TryParseJson(raw)
            });
        }

        private async Task<ScanStartRequest?> ReadScanStartRequest()
        {
            if (Request.ContentLength is null or 0)
                return null;

            try
            {
                using var document = await JsonDocument.ParseAsync(Request.Body);
                var root = document.RootElement.Clone();

                return new ScanStartRequest
                {
                    CaseId = TryGetInt(root, "caseId"),
                    Issue = TryGetString(root, "issue") ?? TryGetString(root, "title"),
                    InvestigationContextJson = ExtractInvestigationContextJson(root)
                };
            }
            catch (JsonException)
            {
                return null;
            }
        }

        private async Task PersistStartedScan(string raw, ScanStartRequest? request)
        {
            using var document = JsonDocument.Parse(raw);
            var root = document.RootElement;
            var scanId = TryGetString(root, "scanId") ?? TryGetString(root, "id");

            if (string.IsNullOrWhiteSpace(scanId))
                return;

            var now = DateTime.UtcNow;
            var userId = GetCurrentUserId();
            var caseId = request?.CaseId;

            if (caseId.HasValue && !await _db.ForensicCases.AnyAsync(c => c.Id == caseId.Value))
                caseId = null;

            if (!caseId.HasValue && !string.IsNullOrWhiteSpace(request?.InvestigationContextJson))
            {
                var forensicCase = new ForensicCase
                {
                    UserId = userId,
                    Title = BuildCaseTitle(request),
                    Issue = request?.Issue,
                    Status = "In Progress",
                    CreatedAt = now
                };

                _db.ForensicCases.Add(forensicCase);
                await _db.SaveChangesAsync();
                caseId = forensicCase.Id;
            }

            var matches = await _db.ScanSessions
                .Include(s => s.Case)
                .Where(s => s.ScanId == scanId)
                .ToListAsync();

            var session = SelectBestSessionOrDefault(matches);

            if (session == null)
            {
                session = new ScanSession
                {
                    ScanId = scanId,
                    CreatedAt = now
                };

                _db.ScanSessions.Add(session);
            }

            session.UserId ??= userId;
            session.CaseId ??= caseId;
            session.Status = TryGetString(root, "status") ?? session.Status;
            session.Progress = TryGetInt(root, "progress") ?? session.Progress;
            session.Phase = TryGetString(root, "phase") ?? session.Phase;
            session.ReadOnlyMode = TryGetBool(root, "readOnlyMode") ?? TryGetBool(root, "read_only_mode") ?? session.ReadOnlyMode;
            session.StartedAt = TryGetDateTime(root, "startedAt") ?? TryGetDateTime(root, "started_at") ?? session.StartedAt ?? now;
            session.InvestigationContextJson = request?.InvestigationContextJson ?? session.InvestigationContextJson;
            session.UpdatedAt = now;

            await _db.SaveChangesAsync();
        }

        private async Task UpdateScanStatus(string scanId, string raw)
        {
            var matches = await _db.ScanSessions
                .Include(s => s.Case)
                .Where(s => s.ScanId == scanId)
                .ToListAsync();

            var session = SelectBestSessionOrDefault(matches);

            if (session == null)
                session = await CreatePlaceholderSession(scanId);

            using var document = JsonDocument.Parse(raw);
            ApplyStatusFields(session, document.RootElement, raw);

            if (IsCompleted(session.Status) && session.Case != null)
            {
                session.Case.Status = "Completed";
                session.Case.UpdatedAt = DateTime.UtcNow;
            }

            await _db.SaveChangesAsync();
        }

        private async Task PersistScanSummary(string scanId, string raw)
        {
            var matches = await _db.ScanSessions
                .Include(s => s.Case)
                .Where(s => s.ScanId == scanId)
                .ToListAsync();

            var session = SelectBestSessionOrDefault(matches);

            if (session == null)
                session = await CreatePlaceholderSession(scanId);

            using var document = JsonDocument.Parse(raw);
            session.SummaryJson = raw;
            ApplyStatusFields(session, document.RootElement, null);
            session.UpdatedAt = DateTime.UtcNow;

            if (IsCompleted(session.Status) || session.CompletedAt.HasValue)
            {
                session.CompletedAt ??= DateTime.UtcNow;

                if (session.Case != null)
                {
                    session.Case.Status = "Completed";
                    session.Case.UpdatedAt = DateTime.UtcNow;
                }
            }

            await _db.SaveChangesAsync();
        }

        private async Task PersistScanAnalysis(string scanId, string summaryRaw, string analysis)
        {
            var matches = await _db.ScanSessions
                .Include(s => s.Case)
                .Where(s => s.ScanId == scanId)
                .ToListAsync();

            var session = SelectBestSessionOrDefault(matches);

            if (session == null)
                session = await CreatePlaceholderSession(scanId);

            session.SummaryJson = summaryRaw;
            session.AnalysisText = analysis;
            session.UpdatedAt = DateTime.UtcNow;

            var severity = ExtractRiskLevel(analysis);

            if (session.Case != null)
            {
                session.Case.Status = "Completed";
                session.Case.Severity = severity ?? session.Case.Severity;
                session.Case.UpdatedAt = DateTime.UtcNow;
            }

            await _db.SaveChangesAsync();
        }

        private async Task SafePersist(Func<Task> persist)
        {
            try
            {
                await persist();
            }
            catch (Exception ex)
            {
                Console.WriteLine($"Scan persistence warning: {ex.Message}");
            }
        }

        private async Task<ScanSession> CreatePlaceholderSession(string scanId)
        {
            var now = DateTime.UtcNow;
            var session = new ScanSession
            {
                ScanId = scanId,
                UserId = GetCurrentUserId(),
                ReadOnlyMode = true,
                CreatedAt = now,
                UpdatedAt = now
            };

            _db.ScanSessions.Add(session);
            await _db.SaveChangesAsync();
            return session;
        }

        private static ScanSession SelectBestSession(IEnumerable<ScanSession> sessions)
        {
            return sessions
                .OrderByDescending(s => s.Report != null)
                .ThenByDescending(s => !string.IsNullOrWhiteSpace(s.AnalysisText))
                .ThenByDescending(s => !string.IsNullOrWhiteSpace(s.SummaryJson))
                .ThenByDescending(s => s.StartedAt ?? s.CreatedAt)
                .ThenByDescending(s => s.UpdatedAt ?? s.CreatedAt)
                .First();
        }

        private static ScanSession? SelectBestSessionOrDefault(IEnumerable<ScanSession> sessions)
        {
            var list = sessions.ToList();
            return list.Count == 0 ? null : SelectBestSession(list);
        }

        private void ApplyStatusFields(ScanSession session, JsonElement root, string? raw)
        {
            session.Status = TryGetString(root, "status") ?? session.Status;
            session.Progress = TryGetInt(root, "progress") ?? session.Progress;
            session.Phase = TryGetString(root, "phase") ?? session.Phase;
            session.ReadOnlyMode = TryGetBool(root, "readOnlyMode") ?? TryGetBool(root, "read_only_mode") ?? session.ReadOnlyMode;
            session.StartedAt = TryGetDateTime(root, "startedAt") ?? TryGetDateTime(root, "started_at") ?? session.StartedAt;
            session.CompletedAt = TryGetDateTime(root, "completedAt") ?? TryGetDateTime(root, "completed_at") ?? session.CompletedAt;
            session.Error = TryGetString(root, "error") ?? session.Error;
            session.UpdatedAt = DateTime.UtcNow;

            if (IsCompleted(session.Status) && !session.CompletedAt.HasValue)
                session.CompletedAt = DateTime.UtcNow;

            if (raw != null && !string.IsNullOrWhiteSpace(session.Error))
                session.Error = session.Error.Length > 4000 ? session.Error[..4000] : session.Error;
        }

        private int? GetCurrentUserId()
        {
            var value = User.FindFirstValue(ClaimTypes.NameIdentifier);
            return int.TryParse(value, out var userId) ? userId : null;
        }

        private async Task<string?> SendToOllama(string prompt)
        {
            var client = _httpClientFactory.CreateClient("Ollama");

            var payload = new
            {
                model = OllamaModel,
                prompt,
                stream = false,
                options = new
                {
                    temperature = 0.2,
                    num_predict = 600,
                    top_p = 0.8
                }
            };

            HttpResponseMessage response;

            try
            {
                response = await client.PostAsJsonAsync("/api/generate", payload);
            }
            catch (HttpRequestException)
            {
                return null;
            }
            catch (TaskCanceledException)
            {
                return null;
            }

            var raw = await response.Content.ReadAsStringAsync();

            if (!response.IsSuccessStatusCode || string.IsNullOrWhiteSpace(raw))
                return null;

            try
            {
                using var document = JsonDocument.Parse(raw);

                if (document.RootElement.TryGetProperty("response", out var responseProperty))
                    return responseProperty.GetString();
            }
            catch (JsonException)
            {
                return null;
            }

            return null;
        }

        private static string BuildAnalysisPrompt(string modelInputText)
        {
            var sb = new StringBuilder();

            sb.AppendLine("You are a digital forensics analyst.");
            sb.AppendLine("Analyze only the read-only scan summary below.");
            sb.AppendLine("Treat read-only mode as an intentional forensic safety control for evidence preservation, not as a limitation or failure.");
            sb.AppendLine("In the Assessment section, include this exact sentence:");
            sb.AppendLine("The scan was performed in read-only mode and did not alter system files.");
            sb.AppendLine("Do not frame read-only mode as missing access, missing permissions, inability, or a failed attempt to change files.");
            sb.AppendLine("Do not claim certainty.");
            sb.AppendLine("Use cautious language such as likely, possible, may indicate, or should be reviewed.");
            sb.AppendLine("Do not invent facts, links, access codes, file paths, processes, IP addresses, or findings that are not in the summary.");
            sb.AppendLine("Avoid unsafe remediation wording. Recommend only evidence preservation, manual review, validation, and controlled inspection.");
            sb.AppendLine("Do not recommend a broader access scan, removal actions, isolation actions, network blocking, registry repair, fake links, or access tokens.");
            sb.AppendLine("Keep the response short, structured, and forensic-focused.");
            sb.AppendLine("Return only the four sections below. Do not add introductions, conclusions, labels, markdown fences, tables, links, or extra sections.");
            sb.AppendLine();
            sb.AppendLine("Use exactly this output structure:");
            sb.AppendLine("Assessment:");
            sb.AppendLine("[2 short sentences maximum. Mention read-only mode and include the exact read-only sentence above.]");
            sb.AppendLine();
            sb.AppendLine("Key Evidence:");
            sb.AppendLine("- [evidence item 1]");
            sb.AppendLine("- [evidence item 2]");
            sb.AppendLine("- [evidence item 3]");
            sb.AppendLine();
            sb.AppendLine("Risk Level:");
            sb.AppendLine("[Low / Medium / High / Critical]");
            sb.AppendLine();
            sb.AppendLine("Safe Next Steps:");
            sb.AppendLine("- Preserve evidence.");
            sb.AppendLine("- Review suspicious processes manually.");
            sb.AppendLine("- Validate external connections.");
            sb.AppendLine("- Inspect suspicious temporary files in a controlled environment.");
            sb.AppendLine("- Do not delete or modify evidence before review.");
            sb.AppendLine();
            sb.AppendLine("Scan summary:");
            sb.AppendLine(modelInputText);

            return sb.ToString();
        }

        private static string? FindStringProperty(JsonElement element, string propertyName)
        {
            if (element.ValueKind == JsonValueKind.Object)
            {
                foreach (var property in element.EnumerateObject())
                {
                    if (string.Equals(property.Name, propertyName, StringComparison.OrdinalIgnoreCase) &&
                        property.Value.ValueKind == JsonValueKind.String)
                    {
                        return property.Value.GetString();
                    }

                    var nestedValue = FindStringProperty(property.Value, propertyName);

                    if (!string.IsNullOrWhiteSpace(nestedValue))
                        return nestedValue;
                }
            }

            if (element.ValueKind == JsonValueKind.Array)
            {
                foreach (var item in element.EnumerateArray())
                {
                    var nestedValue = FindStringProperty(item, propertyName);

                    if (!string.IsNullOrWhiteSpace(nestedValue))
                        return nestedValue;
                }
            }

            return null;
        }

        private static string? TryGetString(JsonElement element, string propertyName)
        {
            if (!TryGetProperty(element, propertyName, out var property))
                return null;

            return property.ValueKind switch
            {
                JsonValueKind.String => property.GetString(),
                JsonValueKind.Number => property.GetRawText(),
                JsonValueKind.True => "true",
                JsonValueKind.False => "false",
                _ => null
            };
        }

        private static int? TryGetInt(JsonElement element, string propertyName)
        {
            if (!TryGetProperty(element, propertyName, out var property))
                return null;

            if (property.ValueKind == JsonValueKind.Number && property.TryGetInt32(out var value))
                return value;

            if (property.ValueKind == JsonValueKind.String && int.TryParse(property.GetString(), out value))
                return value;

            return null;
        }

        private static bool? TryGetBool(JsonElement element, string propertyName)
        {
            if (!TryGetProperty(element, propertyName, out var property))
                return null;

            if (property.ValueKind == JsonValueKind.True)
                return true;

            if (property.ValueKind == JsonValueKind.False)
                return false;

            if (property.ValueKind == JsonValueKind.String && bool.TryParse(property.GetString(), out var value))
                return value;

            return null;
        }

        private static DateTime? TryGetDateTime(JsonElement element, string propertyName)
        {
            if (!TryGetProperty(element, propertyName, out var property))
                return null;

            if (property.ValueKind == JsonValueKind.String &&
                DateTime.TryParse(property.GetString(), out var value))
            {
                return value.ToUniversalTime();
            }

            return null;
        }

        private static bool TryGetProperty(JsonElement element, string propertyName, out JsonElement property)
        {
            if (element.ValueKind == JsonValueKind.Object)
            {
                foreach (var item in element.EnumerateObject())
                {
                    if (string.Equals(item.Name, propertyName, StringComparison.OrdinalIgnoreCase))
                    {
                        property = item.Value;
                        return true;
                    }
                }
            }

            property = default;
            return false;
        }

        private static string? ExtractInvestigationContextJson(JsonElement root)
        {
            if (TryGetProperty(root, "investigationContext", out var context))
                return context.GetRawText();

            if (TryGetProperty(root, "context", out context))
                return context.GetRawText();

            if (TryGetProperty(root, "issue", out _) || TryGetProperty(root, "title", out _))
                return root.GetRawText();

            return null;
        }

        private static string BuildCaseTitle(ScanStartRequest? request)
        {
            if (!string.IsNullOrWhiteSpace(request?.Issue))
            {
                var issue = request.Issue.Trim();
                return issue.Length > 120 ? issue[..120] : issue;
            }

            return "Forensic Investigation";
        }

        private static string? ExtractRiskLevel(string analysis)
        {
            var riskIndex = analysis.IndexOf("Risk Level:", StringComparison.OrdinalIgnoreCase);

            if (riskIndex < 0)
                return null;

            var riskText = analysis[(riskIndex + "Risk Level:".Length)..];
            var line = riskText
                .Split('\n', StringSplitOptions.RemoveEmptyEntries)
                .FirstOrDefault()
                ?.Trim();

            if (string.IsNullOrWhiteSpace(line))
                return null;

            var allowed = new[] { "Low", "Medium", "High", "Critical" };

            return allowed.FirstOrDefault(level => line.Contains(level, StringComparison.OrdinalIgnoreCase));
        }

        private static bool IsCompleted(string? status)
        {
            return string.Equals(status, "completed", StringComparison.OrdinalIgnoreCase) ||
                   string.Equals(status, "complete", StringComparison.OrdinalIgnoreCase) ||
                   string.Equals(status, "finished", StringComparison.OrdinalIgnoreCase) ||
                   string.Equals(status, "done", StringComparison.OrdinalIgnoreCase);
        }

        private static string? NormalizeJsonElement(JsonElement? element)
        {
            if (!element.HasValue || element.Value.ValueKind == JsonValueKind.Undefined || element.Value.ValueKind == JsonValueKind.Null)
                return null;

            return element.Value.GetRawText();
        }

        private static object? TryParseJson(string raw)
        {
            if (string.IsNullOrWhiteSpace(raw))
                return null;

            try
            {
                return JsonSerializer.Deserialize<object>(raw);
            }
            catch (JsonException)
            {
                return raw;
            }
        }

        private static string GetContentType(HttpResponseMessage response)
        {
            return response.Content.Headers.ContentType?.ToString() ?? "application/json";
        }

        public class ScanStartRequest
        {
            public int? CaseId { get; set; }
            public string? Issue { get; set; }
            public string? InvestigationContextJson { get; set; }
        }

        public class ScanReportRequest
        {
            public string? ReportTitle { get; set; }
            public JsonElement? ReportJson { get; set; }
            public string? ReportText { get; set; }
        }
    }
}
