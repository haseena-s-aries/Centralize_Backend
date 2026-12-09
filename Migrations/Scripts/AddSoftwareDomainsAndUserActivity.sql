BEGIN TRANSACTION;
GO

IF NOT EXISTS (
    SELECT * FROM [__EFMigrationsHistory]
    WHERE [MigrationId] = N'20261209113653_AddSoftwareDomainsAndUserActivity'
)
BEGIN
    CREATE TABLE [SoftwareDomains] (
        [Id] int NOT NULL IDENTITY,
        [SoftwareName] nvarchar(150) NOT NULL,
        [DomainUrl] nvarchar(450) NOT NULL,
        [Status] nvarchar(20) NOT NULL,
        [ExpiryDate] date NULL,
        [CreatedAtUtc] datetime2 NOT NULL,
        [UpdatedAtUtc] datetime2 NOT NULL,
        [UpdatedByUserId] int NULL,
        CONSTRAINT [PK_SoftwareDomains] PRIMARY KEY ([Id])
    );
END;
GO

IF NOT EXISTS (
    SELECT * FROM [__EFMigrationsHistory]
    WHERE [MigrationId] = N'20261209113653_AddSoftwareDomainsAndUserActivity'
)
BEGIN
    CREATE TABLE [UserActivityEvents] (
        [Id] bigint NOT NULL IDENTITY,
        [UserId] int NOT NULL,
        [Kind] nvarchar(20) NOT NULL,
        [Module] nvarchar(60) NULL,
        [Seconds] int NOT NULL,
        [OccurredAtUtc] datetime2 NOT NULL,
        CONSTRAINT [PK_UserActivityEvents] PRIMARY KEY ([Id]),
        CONSTRAINT [FK_UserActivityEvents_Users_UserId] FOREIGN KEY ([UserId]) REFERENCES [Users] ([Id]) ON DELETE CASCADE
    );
END;
GO

IF NOT EXISTS (
    SELECT * FROM [__EFMigrationsHistory]
    WHERE [MigrationId] = N'20261209113653_AddSoftwareDomainsAndUserActivity'
)
BEGIN
    CREATE UNIQUE INDEX [IX_SoftwareDomains_DomainUrl] ON [SoftwareDomains] ([DomainUrl]);
END;
GO

IF NOT EXISTS (
    SELECT * FROM [__EFMigrationsHistory]
    WHERE [MigrationId] = N'20261209113653_AddSoftwareDomainsAndUserActivity'
)
BEGIN
    CREATE INDEX [IX_UserActivityEvents_OccurredAtUtc_UserId] ON [UserActivityEvents] ([OccurredAtUtc], [UserId]);
END;
GO

IF NOT EXISTS (
    SELECT * FROM [__EFMigrationsHistory]
    WHERE [MigrationId] = N'20261209113653_AddSoftwareDomainsAndUserActivity'
)
BEGIN
    CREATE INDEX [IX_UserActivityEvents_UserId_Kind] ON [UserActivityEvents] ([UserId], [Kind]);
END;
GO

IF NOT EXISTS (
    SELECT * FROM [__EFMigrationsHistory]
    WHERE [MigrationId] = N'20261209113653_AddSoftwareDomainsAndUserActivity'
)
BEGIN
    INSERT INTO [__EFMigrationsHistory] ([MigrationId], [ProductVersion])
    VALUES (N'20261209113653_AddSoftwareDomainsAndUserActivity', N'8.0.0');
END;
GO

COMMIT;
GO

