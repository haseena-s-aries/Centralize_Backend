BEGIN TRANSACTION;
GO

CREATE TABLE [UserSessions] (
    [Id] uniqueidentifier NOT NULL,
    [UserId] int NOT NULL,
    [TokenHash] nvarchar(64) NOT NULL,
    [PreviousTokenHash] nvarchar(64) NULL,
    [CreatedAtUtc] datetime2 NOT NULL,
    [LastUsedAtUtc] datetime2 NOT NULL,
    [LastRotatedAtUtc] datetime2 NOT NULL,
    [ExpiresAtUtc] datetime2 NOT NULL,
    [AbsoluteExpiresAtUtc] datetime2 NOT NULL,
    [RevokedAtUtc] datetime2 NULL,
    [RevokedReason] nvarchar(50) NULL,
    [RememberMe] bit NOT NULL,
    [RotationCount] int NOT NULL,
    [DeviceId] nvarchar(100) NOT NULL,
    [DeviceName] nvarchar(200) NULL,
    [Platform] nvarchar(20) NOT NULL,
    [UserAgent] nvarchar(512) NULL,
    [IpAddress] nvarchar(45) NULL,
    CONSTRAINT [PK_UserSessions] PRIMARY KEY ([Id]),
    CONSTRAINT [FK_UserSessions_Users_UserId] FOREIGN KEY ([UserId]) REFERENCES [Users] ([Id]) ON DELETE CASCADE
);
GO

CREATE INDEX [IX_UserSessions_ExpiresAtUtc] ON [UserSessions] ([ExpiresAtUtc]);
GO

CREATE INDEX [IX_UserSessions_UserId_DeviceId] ON [UserSessions] ([UserId], [DeviceId]);
GO

INSERT INTO [__EFMigrationsHistory] ([MigrationId], [ProductVersion])
VALUES (N'20261209060732_AddUserSessions', N'8.0.0');
GO

COMMIT;
GO

