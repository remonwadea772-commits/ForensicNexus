using System.Security.Claims;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;
using ForensicNexusAPI.Data;
using ForensicNexusAPI.Models;

namespace ForensicNexusAPI.Controllers
{
    [ApiController]
    [Route("api/chat")]
    public class ChatController : ControllerBase
    {
        private readonly IHttpClientFactory _httpClientFactory;
        private readonly ChatDbContext _chatDb;

        public ChatController(IHttpClientFactory httpClientFactory, ChatDbContext chatDb)
        {
            _httpClientFactory = httpClientFactory;
            _chatDb = chatDb;
        }

        // ================= NEW CHAT =================
        [HttpPost("new")]
        [Authorize]
        public async Task<IActionResult> NewChat()
        {
            var userId = GetUserId();

            if (string.IsNullOrWhiteSpace(userId))
                return Unauthorized();

            var chat = new Chat
            {
                UserId = userId,
                Title = "New Chat",
                CreatedAt = DateTime.UtcNow
            };

            _chatDb.Chats.Add(chat);
            await _chatDb.SaveChangesAsync();

            return Ok(new
            {
                id = chat.Id,
                title = chat.Title
            });
        }

        // ================= LIST CHATS =================
        [HttpGet("chats")]
        [Authorize]
        public async Task<IActionResult> GetChats()
        {
            var userId = GetUserId();

            if (string.IsNullOrWhiteSpace(userId))
                return Unauthorized();

            var chats = await _chatDb.Chats
                .Where(c => c.UserId == userId)
                .OrderByDescending(c => c.CreatedAt)
                .Select(c => new
                {
                    id = c.Id,
                    title = c.Title,
                    createdAt = c.CreatedAt
                })
                .ToListAsync();

            return Ok(chats);
        }

        // ================= HISTORY =================
        [HttpGet("history/{chatId}")]
        [Authorize]
        public async Task<IActionResult> GetHistory(string chatId)
        {
            var userId = GetUserId();

            if (string.IsNullOrWhiteSpace(userId))
                return Unauthorized();

            var exists = await _chatDb.Chats
                .AnyAsync(c => c.Id == chatId && c.UserId == userId);

            if (!exists)
                return NotFound();

            var msgs = await _chatDb.ChatMessages
                .Where(m => m.ChatId == chatId && m.UserId == userId)
                .OrderBy(m => m.CreatedAt)
                .Select(m => new
                {
                    id = m.Id,
                    role = m.Role,
                    content = m.Content,
                    createdAt = m.CreatedAt
                })
                .ToListAsync();

            return Ok(msgs);
        }

        // ================= DELETE CHAT =================
        [HttpDelete("{chatId}")]
        [Authorize]
        public async Task<IActionResult> DeleteChat(string chatId)
        {
            var userId = GetUserId();

            if (string.IsNullOrWhiteSpace(userId))
                return Unauthorized();

            var chat = await _chatDb.Chats
                .FirstOrDefaultAsync(c => c.Id == chatId && c.UserId == userId);

            if (chat == null)
                return NotFound();

            var messages = await _chatDb.ChatMessages
                .Where(m => m.ChatId == chatId && m.UserId == userId)
                .ToListAsync();

            _chatDb.ChatMessages.RemoveRange(messages);
            _chatDb.Chats.Remove(chat);

            await _chatDb.SaveChangesAsync();

            return Ok(new
            {
                deleted = true
            });
        }

        // ================= SEND =================
        [HttpPost("send")]
        [Authorize]
        public async Task<IActionResult> Send([FromBody] ChatRequest request)
        {
            var userId = GetUserId();

            if (string.IsNullOrWhiteSpace(userId))
                return Unauthorized();

            var chat = await _chatDb.Chats
                .FirstOrDefaultAsync(c => c.Id == request.ChatId && c.UserId == userId);

            if (chat == null)
                return NotFound();

            var userText = request.Message?.Trim();

            if (string.IsNullOrWhiteSpace(userText))
            {
                return BadRequest(new
                {
                    error = "Message is empty"
                });
            }

            // Save user message
            _chatDb.ChatMessages.Add(new ChatMessage
            {
                ChatId = request.ChatId,
                UserId = userId,
                Role = "user",
                Content = userText,
                CreatedAt = DateTime.UtcNow
            });

            await _chatDb.SaveChangesAsync();

            // Update chat title
            if (chat.Title == "New Chat" && userText.Length >= 4)
            {
                chat.Title = userText.Length > 48 ? userText[..48] + "..." : userText;
                await _chatDb.SaveChangesAsync();
            }

            var recentMessages = await GetRecentMessages(request.ChatId, userId);

            AiReplyResult aiResult;

            try
            {
                aiResult = await AskOllama(recentMessages);
            }
            catch (Exception ex)
            {
                aiResult = new AiReplyResult
                {
                    Reply =
                        "I had a problem connecting to the local AI model.\n\n" +
                        "Technical details:\n" +
                        ex.Message,
                    Source = "exception",
                    RawModelReply = "",
                    Note = ex.Message
                };
            }

            if (string.IsNullOrWhiteSpace(aiResult.Reply))
            {
                aiResult = new AiReplyResult
                {
                    Reply = BuildEmergencyFallbackReply(recentMessages),
                    Source = "fallback_empty_ollama_reply",
                    RawModelReply = aiResult.RawModelReply,
                    Note = "Ollama returned empty response"
                };
            }

            // Save assistant message
            _chatDb.ChatMessages.Add(new ChatMessage
            {
                ChatId = request.ChatId,
                UserId = userId,
                Role = "assistant",
                Content = aiResult.Reply,
                CreatedAt = DateTime.UtcNow
            });

            await _chatDb.SaveChangesAsync();

            Console.WriteLine($"AI SOURCE: {aiResult.Source}");
            Console.WriteLine($"AI NOTE: {aiResult.Note}");
            Console.WriteLine($"RAW MODEL REPLY: {aiResult.RawModelReply}");
            Console.WriteLine($"FINAL REPLY: {aiResult.Reply}");

            return Ok(new
            {
                reply = aiResult.Reply,
                response = aiResult.Reply,
                source = aiResult.Source,
                rawModelReply = aiResult.RawModelReply,
                note = aiResult.Note
            });
        }

        // ================= RECENT MESSAGES =================
        private async Task<List<ChatMessage>> GetRecentMessages(string chatId, string userId)
        {
            return await _chatDb.ChatMessages
                .Where(m => m.ChatId == chatId && m.UserId == userId)
                .OrderByDescending(m => m.CreatedAt)
                .Take(8)
                .OrderBy(m => m.CreatedAt)
                .ToListAsync();
        }

        // ================= ASK OLLAMA =================
        private async Task<AiReplyResult> AskOllama(List<ChatMessage> recentMessages)
        {
            var client = _httpClientFactory.CreateClient("Ollama");
            client.Timeout = TimeSpan.FromMinutes(3);
            var scanReady = HasEnoughInitialDetails(recentMessages);

            // First try
            var firstPrompt = BuildPrompt(recentMessages, isRetry: false);
            var firstRawReply = await SendToOllamaGenerate(client, firstPrompt);
            var firstCleanReply = CleanModelReply(firstRawReply ?? "", scanReady);

            if (!string.IsNullOrWhiteSpace(firstCleanReply) && !LooksTooWeak(firstCleanReply))
            {
                return new AiReplyResult
                {
                    Reply = firstCleanReply,
                    Source = "ollama",
                    RawModelReply = firstRawReply ?? "",
                    Note = "model_reply_used"
                };
            }

            // Retry with stronger instruction
            var retryPrompt = BuildPrompt(recentMessages, isRetry: true);
            var retryRawReply = await SendToOllamaGenerate(client, retryPrompt);
            var retryCleanReply = CleanModelReply(retryRawReply ?? "", scanReady);

            if (!string.IsNullOrWhiteSpace(retryCleanReply))
            {
                return new AiReplyResult
                {
                    Reply = retryCleanReply,
                    Source = "ollama_retry",
                    RawModelReply = retryRawReply ?? "",
                    Note = "model_retry_reply_used"
                };
            }

            return new AiReplyResult
            {
                Reply = "",
                Source = "ollama_empty",
                RawModelReply = firstRawReply ?? "",
                Note = "model_returned_empty_or_weak_reply"
            };
        }

        // ================= OLLAMA GENERATE =================
        private async Task<string?> SendToOllamaGenerate(HttpClient client, string prompt)
        {
            var payload = new
            {
                model = "forensicnew-fixed",
                prompt = prompt,
                stream = false,
                options = new
                {
                    temperature = 0.35,
                    num_predict = 260,
                    top_p = 0.82,
                    repeat_penalty = 1.25,
                    stop = new[]
                    {
                        "\nUser:",
                        "\nUSER:",
                        "\nUser messages:",
                        "\nLatest user message:",
                        "\nPrevious assistant replies:",
                        "\nAssistant Recommendation:",
                        "\nRaw Model Reply:",
                        "\nSystem:",
                        "\n### User",
                        "\nUser Input:",
                        "\nInvestigator Response:",
                        "\nExamples:",
                        "\nNow answer the next user message."
                    }
                }
            };

            var json = JsonSerializer.Serialize(payload);

            var content = new StringContent(
                json,
                Encoding.UTF8,
                "application/json"
            );

            var response = await client.PostAsync("http://localhost:11434/api/generate", content);
            var raw = await response.Content.ReadAsStringAsync();

            Console.WriteLine("========== RAW OLLAMA RESPONSE ==========");
            Console.WriteLine(raw);
            Console.WriteLine("=========================================");

            if (!response.IsSuccessStatusCode)
            {
                return
                    "Ollama Error:\n" +
                    $"Status Code: {response.StatusCode}\n\n" +
                    "Raw Response:\n" +
                    raw;
            }

            if (string.IsNullOrWhiteSpace(raw))
                return null;

            try
            {
                using var doc = JsonDocument.Parse(raw);

                if (doc.RootElement.TryGetProperty("response", out var responseProperty))
                {
                    return responseProperty.GetString();
                }

                return "";
            }
            catch (JsonException)
            {
                return "";
            }
        }

        // ================= PROMPT =================
        private string BuildPrompt(List<ChatMessage> recentMessages, bool isRetry)
        {
            var userMessages = recentMessages
                .Where(m => m.Role == "user")
                .Select(m => m.Content.Trim())
                .Where(m => !string.IsNullOrWhiteSpace(m))
                .TakeLast(5)
                .ToList();

            var lastUserMessage = userMessages.LastOrDefault() ?? "";
            var hasEnoughDetails = HasEnoughInitialDetails(recentMessages);
            var compactContext = BuildCompactUserContext(userMessages);

            var sb = new StringBuilder();

            sb.AppendLine("You are ForensicNexus AI Investigator.");
            sb.AppendLine("Reply as a digital forensics triage assistant.");
            sb.AppendLine("Keep responses short, professional, and forensic-focused.");
            sb.AppendLine("Do not use slang.");
            sb.AppendLine("Do not give long generic advice.");
            sb.AppendLine("Do not write examples.");
            sb.AppendLine("Do not write User Input.");
            sb.AppendLine("Do not write Investigator Response.");
            sb.AppendLine("Do not copy the prompt.");
            sb.AppendLine("Do not invent facts.");
            sb.AppendLine("Do not confirm hacking or infection without scan results.");
            sb.AppendLine("Use careful words like possible, suspected, may indicate, or needs investigation.");
            sb.AppendLine("Do not recommend destructive actions such as delete, kill, quarantine, block IP, registry cleanup, or cleanup steps.");
            sb.AppendLine("Do not write labels such as Recommendation (Run Scan), Assistant Recommendation, or Run Scan Recommendation.");
            sb.AppendLine();

            sb.AppendLine("Known user details:");
            sb.AppendLine(compactContext);
            sb.AppendLine();

            sb.AppendLine($"Current user message: {lastUserMessage}");
            sb.AppendLine();

            if (!hasEnoughDetails)
            {
                sb.AppendLine("The user has not provided enough useful triage details yet.");
                sb.AppendLine("If the user only says vague things like their PC is hacked, slow, infected, or has suspicious network activity, do not recommend a scan yet.");
                sb.AppendLine("Reply with one short sentence acknowledging the concern, then ask 2-4 short targeted triage questions.");
                sb.AppendLine("Ask about when it started, the symptoms, suspicious indicators, recent installs or downloads, login alerts, unknown programs, popups, or network activity.");
                sb.AppendLine("Do not mention Run Scan.");
                sb.AppendLine("Do not include this sentence yet: A read-only forensic scan is recommended. You can click Run Scan now.");
            }
            else
            {
                sb.AppendLine("The user has provided enough useful triage details.");
                sb.AppendLine("Briefly summarize the suspected issue and the evidence.");
                sb.AppendLine("Mention that the scan is read-only.");
                sb.AppendLine("Recommend the scan using exactly this sentence:");
                sb.AppendLine("A read-only forensic scan is recommended. You can click Run Scan now.");
                sb.AppendLine("Do not replace that sentence with any other wording.");
                sb.AppendLine("Do not write Recommendation (Run Scan).");
                sb.AppendLine("Do not add another Run Scan recommendation sentence.");
            }

            if (isRetry)
            {
                sb.AppendLine();
                sb.AppendLine("Retry instruction:");
                sb.AppendLine("Your previous answer was weak or leaked examples.");
                sb.AppendLine("Reply naturally as the investigator only.");
                sb.AppendLine("Do not output labels or example sections.");
            }

            sb.AppendLine();
            sb.AppendLine("Assistant:");

            return sb.ToString();
        }

        private string BuildCompactUserContext(List<string> userMessages)
        {
            if (userMessages.Count == 0)
                return "- No details yet.";

            var combined = string.Join("\n", userMessages).ToLower();

            var details = new List<string>();

            if (ContainsAny(combined, "hack", "hacked"))
                details.Add("- User suspects hacking.");

            if (ContainsAny(combined, "malware", "virus", "trojan"))
                details.Add("- User suspects malware.");

            if (ContainsAny(combined, "slow", "lag", "freeze", "freezing"))
                details.Add("- User reports slow performance.");

            if (ContainsAny(combined, "unknown program", "unknown programs", "unknown process", "unknown processes", "task manager"))
                details.Add("- User reports unknown programs or processes.");

            if (ContainsAny(combined, "network", "traffic", "sending data", "connection", "unknown ip", "open port"))
                details.Add("- User reports suspicious network activity.");

            if (ContainsAny(combined, "login", "password", "account", "unauthorized"))
                details.Add("- User reports possible unauthorized access.");

            if (ContainsAny(combined, "yesterday", "today", "started", "since", "last night", "this morning"))
                details.Add("- User mentioned when the issue started.");

            if (ContainsAny(combined, "popup", "popups", "redirect"))
                details.Add("- User reports popups or browser redirects.");

            if (details.Count == 0)
                return "- User has not provided specific evidence yet.";

            return string.Join("\n", details);
        }

        // ================= CLEAN MODEL REPLY =================
        private string CleanModelReply(string aiText, bool scanReady)
        {
            var reply = aiText.Trim();

            reply = RemoveAssistantPrefix(reply);

            if (string.IsNullOrWhiteSpace(reply))
                return "";

            reply = CutPromptLeak(reply);

            if (string.IsNullOrWhiteSpace(reply))
                return "";

            // Soft safety edits
            reply = reply.Replace("Your PC has been hacked", "Your PC may be compromised", StringComparison.OrdinalIgnoreCase);
            reply = reply.Replace("Your computer has been hacked", "Your computer may be compromised", StringComparison.OrdinalIgnoreCase);
            reply = reply.Replace("Your PC is hacked", "Your PC may be compromised", StringComparison.OrdinalIgnoreCase);
            reply = reply.Replace("Your PC has been infected", "Your PC may have suspicious activity", StringComparison.OrdinalIgnoreCase);
            reply = reply.Replace("Your PC was recently infected", "Your PC may have suspicious activity", StringComparison.OrdinalIgnoreCase);
            reply = reply.Replace("Your system has been compromised", "Your system may show suspicious indicators", StringComparison.OrdinalIgnoreCase);
            reply = reply.Replace("delete the", "preserve the", StringComparison.OrdinalIgnoreCase);
            reply = reply.Replace("kill the", "document the", StringComparison.OrdinalIgnoreCase);
            reply = reply.Replace("quarantine the", "flag the", StringComparison.OrdinalIgnoreCase);
            reply = reply.Replace("block the IP", "record the IP", StringComparison.OrdinalIgnoreCase);
            reply = reply.Replace("clean the registry", "review the registry evidence", StringComparison.OrdinalIgnoreCase);
            reply = EnforceScanReadinessSentence(reply, scanReady);

            return reply.Trim();
        }

        private string EnforceScanReadinessSentence(string reply, bool scanReady)
        {
            const string exactReadinessSentence = "A read-only forensic scan is recommended. You can click Run Scan now.";

            var lines = reply
                .Replace(exactReadinessSentence, "")
                .Split('\n')
                .Select(line => line.TrimEnd())
                .Where(line =>
                    !line.Contains("Run Scan", StringComparison.OrdinalIgnoreCase) &&
                    !line.Contains("Recommendation (Run Scan)", StringComparison.OrdinalIgnoreCase) &&
                    !line.Contains("scan is recommended", StringComparison.OrdinalIgnoreCase))
                .ToList();

            var cleaned = string.Join("\n", lines).Trim();

            if (!scanReady)
                return cleaned;

            if (string.IsNullOrWhiteSpace(cleaned))
                return exactReadinessSentence;

            return $"{cleaned}\n\n{exactReadinessSentence}";
        }

        private bool LooksTooWeak(string reply)
        {
            var lower = reply.ToLower().Trim();

            if (lower.Length < 45)
                return true;

            var weakPhrases = new[]
            {
                "what do you mean",
                "what do you mean by",
                "can you clarify",
                "please clarify",
                "i don't understand"
            };

            foreach (var phrase in weakPhrases)
            {
                if (lower.Contains(phrase) && lower.Length < 120)
                    return true;
            }

            return false;
        }

        private string CutPromptLeak(string reply)
        {
            var leakMarkers = new[]
            {
                "User messages:",
                "Latest user message:",
                "Previous assistant replies:",
                "Assistant Recommendation:",
                "Raw Model Reply:",
                "Known details from the user:",
                "Known user details:",
                "Rules:",
                "Reply now as the assistant only:",
                "Good style example:",
                "Important retry instruction:",
                "Retry instruction:",
                "User Input:",
                "Investigator Response:",
                "Examples:",
                "Now answer the next user message.",
                "System:"
            };

            foreach (var marker in leakMarkers)
            {
                var index = reply.IndexOf(marker, StringComparison.OrdinalIgnoreCase);

                if (index >= 0)
                {
                    reply = reply.Substring(0, index).Trim();
                }
            }

            return reply.Trim();
        }

        private string RemoveAssistantPrefix(string reply)
        {
            var prefixes = new[]
            {
                "Assistant reply:",
                "Assistant:",
                "Investigator:",
                "ForensicNexus:",
                "AI:",
                "Reply:"
            };

            foreach (var prefix in prefixes)
            {
                if (reply.StartsWith(prefix, StringComparison.OrdinalIgnoreCase))
                {
                    return reply.Substring(prefix.Length).Trim();
                }
            }

            return reply.Trim();
        }

        // ================= EMERGENCY FALLBACK ONLY =================
        private string BuildEmergencyFallbackReply(List<ChatMessage> recentMessages)
        {
            var lastUserMessage = recentMessages
                .Where(m => m.Role == "user")
                .OrderByDescending(m => m.CreatedAt)
                .FirstOrDefault()?.Content ?? "";

            var lower = lastUserMessage.ToLower();

            if (lower.Contains("hack") || lower.Contains("hacked"))
            {
                return
@"I understand that you suspect possible unauthorized activity.

Before recommending a scan, I need to know:
1. When did the issue start?
2. What symptoms made you suspicious?
3. Did you notice unknown programs, popups, login alerts, or suspicious network activity?
4. Did you install or download anything recently?";
            }

            if (lower.Contains("slow") || lower.Contains("lag") || lower.Contains("freeze"))
            {
                return
@"I understand that the device is running slow.

Before recommending a scan, I need to know:
1. When did the slowdown start?
2. What symptoms are you seeing besides slowness?
3. Do you see unknown programs, popups, login alerts, or suspicious network activity?
4. Did you install or download anything recently?";
            }

            if (lower.Contains("malware") || lower.Contains("virus") || lower.Contains("trojan") || lower.Contains("infection"))
            {
                return
@"I understand that you suspect a possible malware issue.

Before recommending a scan, I need to know:
1. When did the issue start?
2. What symptoms made you suspect malware?
3. Did you notice unknown programs, popups, browser redirects, or antivirus alerts?
4. Did you install or download anything recently?";
            }

            if (lower.Contains("network") || lower.Contains("traffic") || lower.Contains("unknown ip") || lower.Contains("connection"))
            {
                return
@"I understand that you noticed possible suspicious network activity.

Before recommending a scan, I need to know:
1. When did you first notice it?
2. What network behavior looked suspicious?
3. Did you see unknown processes, login alerts, or repeated connections?
4. Did you install or download anything recently?";
            }

            return
@"I understand. I need a bit more detail before recommending a scan.

Tell me:
1. When did the issue start?
2. What symptoms made you suspicious?
3. Did you notice unknown programs, popups, login alerts, or suspicious network activity?
4. Did you install or download anything recently?";
        }

        // ================= DETECT DETAILS =================
        private bool HasEnoughInitialDetails(List<ChatMessage> recentMessages)
        {
            var combined = string.Join("\n", recentMessages.Select(m => m.Content)).ToLower();

            var hasTime = ContainsAny(
                combined,
                "yesterday",
                "today",
                "last night",
                "this morning",
                "started",
                "since",
                "hours",
                "days",
                "week",
                "recent",
                "recently"
            );

            var hasSymptom = ContainsAny(
                combined,
                "slow",
                "lag",
                "freeze",
                "freezing",
                "crash",
                "popup",
                "popups",
                "redirect",
                "strange",
                "weird",
                "sending data",
                "continuous",
                "continuously",
                "network activity",
                "network traffic",
                "login alert",
                "login alerts",
                "antivirus alert",
                "antivirus alerts"
            );

            var hasSuspiciousIndicator = ContainsAny(
                combined,
                "unknown program",
                "unknown programs",
                "task manager",
                "unknown process",
                "unknown processes",
                "suspicious file",
                "suspicious files",
                "antivirus alert",
                "unknown login",
                "password change",
                "network connection",
                "network connections",
                "high cpu",
                "high memory",
                "startup",
                "unknown ip",
                "open port",
                "open ports",
                "downloaded",
                "installed",
                "install",
                "download"
            );

            return hasTime && hasSymptom && hasSuspiciousIndicator;
        }

        // ================= HELPER =================
        private bool ContainsAny(string text, params string[] words)
        {
            foreach (var word in words)
            {
                if (text.Contains(word))
                    return true;
            }

            return false;
        }

        private string? GetUserId()
        {
            return User.FindFirstValue(ClaimTypes.NameIdentifier);
        }
    }

    // ================= SUPPORT CLASSES =================
    public class AiReplyResult
    {
        public string Reply { get; set; } = "";
        public string Source { get; set; } = "";
        public string RawModelReply { get; set; } = "";
        public string Note { get; set; } = "";
    }

    public class ChatRequest
    {
        [JsonPropertyName("chatId")]
        public string ChatId { get; set; } = "";

        [JsonPropertyName("message")]
        public string Message { get; set; } = "";
    }

    public class OllamaGenerateResponse
    {
        [JsonPropertyName("response")]
        public string? Response { get; set; }
    }
}
