# SOX IT general controls: 30 controls, written for this project.
# The Sarbanes-Oxley Act (section 404) requires management to assess, and the
# auditor to attest to, internal control over financial reporting. It has no
# control list. Auditors test IT general controls (ITGCs) over the systems that
# support financial reporting, in four areas: access to programs and data,
# program changes, program development and computer operations. This catalog
# lists the ITGCs commonly tested in those areas, with IDs and titles of its own.
# Your auditor's ITGC matrix is the authority on what is in scope.
#
# The controls an endpoint can show evidence for carry checks. Most ITGCs are
# processes, so they are Manual here: each Note names the evidence an auditor
# usually asks for, so the report doubles as a checklist. Complete = $false,
# because the catalog is the project's own selection, and PartialNote says so in
# every report. The act sets no numbers, so the thresholds are the example
# profile's.
# Field meanings are in frameworks/README.md.

@{
    Id = 'SOX-ITGC'
    Name = 'SOX IT general controls (endpoint view)'
    Source = 'https://pcaobus.org/oversight/standards/auditing-standards/details/AS2201'
    Levels = @('ITGC')
    Complete = $false
    PartialNote = 'SOX has no control list of its own: this catalog is the IT general controls commonly tested, chosen for this project. Your auditor''s ITGC matrix decides what is in scope.'
    Thresholds = @{}
    Requirements = @(
        # Access to programs and data
        @{
            Id = 'APD-01'
            Family = 'APD'
            Level = 'ITGC'
            Title = 'New access is granted only on an approved request'
            Checks = @()
            Note = 'Not observable on the endpoint. Evidence: for a sample of new users, the access request and its approval dated before the access was granted.'
        }
        @{
            Id = 'APD-02'
            Family = 'APD'
            Level = 'ITGC'
            Title = 'Access is removed promptly when people leave or change roles'
            Checks = @()
            Note = 'Not observable on the endpoint. Evidence: a list of leavers from HR compared with the dates their accounts were disabled, and role changes with the access removed.'
        }
        @{
            Id = 'APD-03'
            Family = 'APD'
            Level = 'ITGC'
            Title = 'User access is reviewed periodically'
            Checks = @()
            Note = 'Not observable on the endpoint. Evidence: signed access reviews (often quarterly) of the financial applications, databases and servers, with the changes they asked for made.'
        }
        @{
            Id = 'APD-04'
            Family = 'APD'
            Level = 'ITGC'
            Title = 'Administrative access is limited to authorized people'
            Checks = @('AC-LocalAdminCount', 'AC-UacEnabled', 'AC-UacPromptBehavior')
            Note = 'Shows the local Administrators group and elevation settings. An approved list of administrators, and the domain and application admin roles, are reviewed separately.'
        }
        @{
            Id = 'APD-05'
            Family = 'APD'
            Level = 'ITGC'
            Title = 'Each user has a unique account; shared and default accounts are disabled'
            Checks = @('AC-GuestDisabled', 'AC-NoPasswordNotRequired')
            Note = 'Shows local accounts. Shared or generic accounts in the financial applications are reviewed separately.'
        }
        @{
            Id = 'APD-06'
            Family = 'APD'
            Level = 'ITGC'
            Title = 'Passwords meet the password policy'
            Checks = @('IA-PasswordComplexity', 'IA-PasswordHistory', 'IA-StoredPasswordProtection', 'IA-BlankPasswordConsoleOnly')
            Note = 'Shows the local password policy. The domain policy and each financial application''s own password settings are reviewed separately.'
        }
        @{ Id = 'APD-07'; Family = 'APD'; Level = 'ITGC'; Title = 'Accounts lock after repeated failed logons'; Checks = @('AC-AccountLockout') }
        @{ Id = 'APD-08'; Family = 'APD'; Level = 'ITGC'; Title = 'Unattended sessions lock'; Checks = @('AC-InactivityLock', 'AC-RdpIdleTimeout') }
        @{
            Id = 'APD-09'
            Family = 'APD'
            Level = 'ITGC'
            Title = 'Remote and network logons are authenticated and encrypted'
            Checks = @('AC-RdpProtected', 'IA-NtlmV2Only', 'SC-LegacyTlsDisabled')
            Note = 'Shows the endpoint''s settings. VPN, multifactor authentication and remote access to the financial applications are reviewed separately.'
        }
        @{ Id = 'APD-10'; Family = 'APD'; Level = 'ITGC'; Title = 'The host firewall blocks unsolicited network access'; Checks = @('SC-FirewallEnabled') }
        @{
            Id = 'APD-11'
            Family = 'APD'
            Level = 'ITGC'
            Title = 'Data on the device is encrypted at rest'
            Checks = @('SC-BitLocker')
            Note = 'Shows the operating system volume. Encryption of the financial databases and their backups is reviewed separately.'
        }
        @{
            Id = 'APD-12'
            Family = 'APD'
            Level = 'ITGC'
            Title = 'Security events are logged and kept'
            Checks = @('AU-AuditPolicy', 'AU-SecurityLogSize')
            Note = 'Shows local logging. Evidence that the logs are collected centrally and reviewed is gathered separately.'
        }
        @{
            Id = 'APD-13'
            Family = 'APD'
            Level = 'ITGC'
            Title = 'Privileged activity and changes to accounts and groups are logged'
            Checks = @('AU-SensitivePrivilegeUse')
            Expect = @(
                @{ Source = 'Audit'; Subcategory = 'User Account Management'; Setting = 'Success' }
                @{ Source = 'Audit'; Subcategory = 'Security Group Management'; Setting = 'Success' }
            )
            Note = 'Shows that the events are recorded. Evidence that someone reviews privileged activity is gathered separately.'
        }
        @{
            Id = 'APD-14'
            Family = 'APD'
            Level = 'ITGC'
            Title = 'Incompatible duties are separated'
            Checks = @()
            Note = 'Not observable on the endpoint. Evidence: a segregation-of-duties matrix for the financial applications, and a check that no one holds conflicting roles, or the compensating review where someone must.'
        }
        @{
            Id = 'APD-15'
            Family = 'APD'
            Level = 'ITGC'
            Title = 'Physical access to servers and network equipment is restricted'
            Checks = @()
            Note = 'Not observable on the endpoint. Evidence: the badge or key list for the server room or data center, its periodic review, and the hosting provider''s SOC 1 or SOC 2 report where one is used.'
        }

        # Program changes
        @{
            Id = 'PC-01'
            Family = 'PC'
            Level = 'ITGC'
            Title = 'Changes are requested, tested and approved before they reach production'
            Checks = @()
            Note = 'Not observable on the endpoint. Evidence: for a sample of changes from the system''s change log, the ticket, test results and approval, all dated before the change was made.'
        }
        @{
            Id = 'PC-02'
            Family = 'PC'
            Level = 'ITGC'
            Title = 'Emergency changes are approved and reviewed after the fact'
            Checks = @()
            Note = 'Not observable on the endpoint. Evidence: the list of emergency changes, each with its after-the-fact approval and review.'
        }
        @{
            Id = 'PC-03'
            Family = 'PC'
            Level = 'ITGC'
            Title = 'Developers cannot move their own changes into production'
            Checks = @()
            Note = 'Not observable on the endpoint. Evidence: who can deploy to production, compared with who develops; where one person does both, a review of their changes.'
        }
        @{
            Id = 'PC-04'
            Family = 'PC'
            Level = 'ITGC'
            Title = 'Security updates are installed promptly'
            Checks = @('SI-UpdateRecency')
            Note = 'Shows the newest installed update. The patch process and its approvals are reviewed separately.'
        }
        @{
            Id = 'PC-05'
            Family = 'PC'
            Level = 'ITGC'
            Title = 'Users cannot install software with elevated rights on their own'
            Checks = @('CM-AlwaysInstallElevated', 'AC-UacPromptBehavior')
            Note = 'Shows the endpoint''s installer and elevation settings. Software approval and application control are reviewed separately.'
        }
        @{
            Id = 'PC-06'
            Family = 'PC'
            Level = 'ITGC'
            Title = 'Systems are configured to an approved baseline'
            Checks = @('CM-NonessentialServices', 'CM-Smb1Disabled', 'CM-AutoplayDisabled')
            Note = 'Shows a few baseline settings. Compare the machine with the organization''s documented baseline; a DISA STIG or CIS scan with this tool gives the detail.'
        }

        # Program development
        @{
            Id = 'PD-01'
            Family = 'PD'
            Level = 'ITGC'
            Title = 'New systems and major changes follow a documented development process'
            Checks = @()
            Note = 'Not observable on the endpoint. Evidence: the development or acquisition methodology, and for new financial systems in the period, its requirements, design and approval records.'
        }
        @{
            Id = 'PD-02'
            Family = 'PD'
            Level = 'ITGC'
            Title = 'Users test and accept new systems before go-live'
            Checks = @()
            Note = 'Not observable on the endpoint. Evidence: user acceptance test results and the business owner''s sign-off before go-live.'
        }
        @{
            Id = 'PD-03'
            Family = 'PD'
            Level = 'ITGC'
            Title = 'Data moved into a new system is complete and accurate'
            Checks = @()
            Note = 'Not observable on the endpoint. Evidence: the data conversion plan, and record counts and control totals reconciled between the old and new systems, with sign-off.'
        }

        # Computer operations
        @{
            Id = 'CO-01'
            Family = 'CO'
            Level = 'ITGC'
            Title = 'Scheduled jobs and interfaces are monitored and failures resolved'
            Checks = @()
            Note = 'Not observable on the endpoint. Evidence: the job schedule, who may change it, and for a sample of failed jobs, the alert and its resolution.'
        }
        @{
            Id = 'CO-02'
            Family = 'CO'
            Level = 'ITGC'
            Title = 'Backups run as scheduled and restores are tested'
            Checks = @()
            Note = 'Not observable on the endpoint. Evidence: the backup schedule and job reports, failures followed up, and a recent restore test of the financial data.'
        }
        @{
            Id = 'CO-03'
            Family = 'CO'
            Level = 'ITGC'
            Title = 'Incidents and problems are recorded and tracked to resolution'
            Checks = @()
            Note = 'Not observable on the endpoint. Evidence: the incident log, and for a sample of incidents affecting financial systems, their resolution and any root-cause review.'
        }
        @{
            Id = 'CO-04'
            Family = 'CO'
            Level = 'ITGC'
            Title = 'Malware protection is on and current'
            Checks = @('SI-AntivirusActive', 'SI-SignatureAge', 'SI-ScanRecency')
        }
        @{
            Id = 'CO-05'
            Family = 'CO'
            Level = 'ITGC'
            Title = 'Clocks are synchronized, so logs and transactions carry the right time'
            Checks = @('AU-TimeSync')
        }
        @{
            Id = 'CO-06'
            Family = 'CO'
            Level = 'ITGC'
            Title = 'Outsourced services are covered by a service auditor''s report'
            Checks = @()
            Note = 'Not observable on the endpoint. Evidence: SOC 1 reports for the service organizations that process financial data, reviewed, with their complementary user entity controls in place.'
        }
    )
}
