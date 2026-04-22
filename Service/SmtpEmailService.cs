using CentralAuthApi.Emails;
using CentralAuthApi.Service;
using MailKit.Security;
using Microsoft.Extensions.Options;
using MimeKit;

public class SmtpEmailService : IEmailService
{
    private readonly EmailSettings _settings;

    public SmtpEmailService(IOptions<EmailSettings> options)
    {
        _settings = options.Value;
    }

    public async Task SendEmailAsync(string to, string subject, string body)
    {
        var message = new MimeMessage();
        message.From.Add(new MailboxAddress("Notification Service", _settings.From));
        message.To.Add(MailboxAddress.Parse(to));
        message.Subject = subject;
        message.Body = new TextPart("html") { Text = body };

        // ✅ Port 465 = SslOnConnect, Port 587 = StartTls
        var socketOption = _settings.Port == 465
            ? SecureSocketOptions.SslOnConnect
            : SecureSocketOptions.StartTls;

        using var client = new MailKit.Net.Smtp.SmtpClient();
        client.Timeout = 15000;
        client.ServerCertificateValidationCallback = (s, c, h, e) => true;

        // ✅ Now actually uses socketOption
        await client.ConnectAsync(_settings.SmtpServer, _settings.Port, socketOption);
        await client.AuthenticateAsync(_settings.Username, _settings.Password);
        await client.SendAsync(message);
        await client.DisconnectAsync(true);
    }
}