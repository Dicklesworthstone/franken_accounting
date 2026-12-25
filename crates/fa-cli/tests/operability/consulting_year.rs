//! A consulting firm keeps its books for a year with `fa` alone (fa-r8zg.50).
//!
//! Every feature here has tests of its own. This is where they meet: one book,
//! the commands a bookkeeper would type, and a year of ordinary papers. What
//! the book must show is worked out here from the papers, in cents; nothing
//! expected is read from the product. When a step fails the product changes,
//! never the papers. Where output prints a next step, the year takes it.

// Cents are written behind the thousands: `6_495_00` is 6,495.00.
#![allow(clippy::inconsistent_digit_grouping)]

use std::collections::BTreeMap;

use super::firm::{Firm, cents, day, field, last_day, leg, period, word};

/// The accounts this firm adds to the shipped chart.
const OWN_ACCOUNTS: [&str; 13] = [
    r#"{"code":"1015","name":"Euro account","type":"Asset","unit":"EUR","parent":"1000","roles":["cash"]}"#,
    r#"{"code":"1205","name":"Accounts receivable, euro","type":"Asset","unit":"EUR","parent":"1","roles":["receivable"]}"#,
    r#"{"code":"1206","name":"Euro receivable valuation","type":"Asset","unit":"USD","parent":"1","roles":["receivable"]}"#,
    r#"{"code":"1210","name":"Unbilled work","type":"Asset","unit":"USD","parent":"1","roles":["other_current_asset"]}"#,
    r#"{"code":"1410","name":"Prepaid expenses used","type":"Asset","unit":"USD","parent":"1","normal_balance":"credit","roles":["other_current_asset"]}"#,
    r#"{"code":"3900","name":"Currency conversion","type":"Equity","unit":"any-currency","parent":"3"}"#,
    r#"{"code":"4110","name":"Service revenue, euro","type":"Revenue","unit":"EUR","parent":"4"}"#,
    r#"{"code":"4700","name":"Unrealized exchange difference","type":"Revenue","unit":"USD","parent":"4","roles":["other_income"]}"#,
    r#"{"code":"4710","name":"Realized exchange difference","type":"Revenue","unit":"USD","parent":"4","roles":["other_income"]}"#,
    r#"{"code":"4910","name":"Gain or loss on equipment sold","type":"Revenue","unit":"USD","parent":"4","roles":["other_income"]}"#,
    r#"{"code":"6850","name":"Bad debts","type":"Expense","unit":"USD","parent":"6"}"#,
    r#"{"code":"9010","name":"Hours worked for clients","type":"Statistical","unit":"HOUR"}"#,
    r#"{"code":"9020","name":"Hours available","type":"Statistical","unit":"HOUR"}"#,
];

const PARTIES: [(&str, &str, &str); 9] = [
    ("ARDEN", "Customer", "Arden Dental Group"),
    ("BRISK", "Customer", "Brisk Couriers"),
    ("KOELN", "Customer", "Koelner Werkzeugbau"),
    ("LANDLORD", "Vendor", "Fifth Street Properties"),
    ("INSURER", "Vendor", "Harbor Mutual"),
    ("POWER", "Vendor", "City Power and Water"),
    ("LAPTOPS", "Vendor", "Office Machines Direct"),
    ("EMP-ROSS", "Employee", "Dana Ross"),
    ("EMP-IBE", "Employee", "Chidi Ibe"),
];

const TIMESHEET_RULE: &str = r#"rule timesheet v1 for event Sale {
  let fee = event.resource("fee", "USD")
  let hours = event.resource("hours", "HOUR")
  debit "1210" fee
  credit "4100" fee
  debit "9010" hours
  credit "9020" hours
}
"#;

const RETAINER: &str =
    r#"amount="6000.00 USD" tax_amount="495.00 USD" tax_account=2300 account=4100 item=retainer"#;

/// `total * part / parts`, rounded half to even: what `part` of `parts` equal
/// months have used of a policy.
fn share(total: i64, part: i64, parts: i64) -> i64 {
    let (floor, rest) = (total * part / parts, total * part % parts);
    match (2 * rest).cmp(&parts) {
        std::cmp::Ordering::Less => floor,
        std::cmp::Ordering::Greater => floor + 1,
        std::cmp::Ordering::Equal => floor + floor % 2,
    }
}

/// What later months need from earlier ones.
#[derive(Default)]
struct Year {
    sales_tax: i64,
    mistyped_fee: String,
    /// Euro invoices by the month in which they are paid.
    euro_due: BTreeMap<usize, String>,
    accrued: bool,
}

struct Consulting(Firm);

impl Consulting {
    // ---- the year before

    fn set_up(&mut self) {
        let firm = &mut self.0;
        firm.fa(
            "book create --name 'Halden Advisory' --base-unit USD --calendar monthly \
             --time-zone UTC --opening-date 2024-01-01",
        );
        firm.fa("chart import --template us-gaap-smb");
        // Their headings are in the book, not in this file: the refusal names
        // the command that opens one account under a heading.
        firm.file(
            "own-accounts.json",
            &format!(r#"{{"accounts":[{}]}}"#, OWN_ACCOUNTS.join(",")),
        );
        let refusal = firm.refused(2, "FA-REF-100", "chart import own-accounts.json");
        let fix = word(field(&refusal, "fix"), "text");
        assert!(
            fix.contains("fa chart open <account.json> --opened <YYYY-MM-DD>"),
            "{fix}"
        );
        firm.open_accounts(&OWN_ACCOUNTS);
        firm.add_years_and_people(&PARTIES);
        firm.fa("subledger add AR --control 1200 --kind receivables --name 'Trade receivables'");
        firm.fa("subledger add AP --control 2000 --kind payables --name 'Trade payables'");
        firm.route_the_close(&["4700", "4710", "4910", "6850"], "4110");
    }

    /// The rule that turns a time sheet into a fee and its hours.
    fn activate_the_timesheet_rule(&mut self) {
        let firm = &mut self.0;
        firm.month = "2025".to_string();
        firm.file("timesheet.rule", TIMESHEET_RULE);
        let rule = word(&firm.fa("rule propose timesheet.rule"), "ir_digest");
        let planned = firm.fa(&format!("rule activate {rule} --from 2025-01-01 --dry-run"));
        firm.file("rule.plan", &word(&planned, "bytes"));
        firm.commit(
            "rule activate",
            "rule.plan",
            &word(&planned, "proposal_digest"),
            &["controller", "partner"],
        );
    }

    // ---- 2025

    fn month(&mut self, m: usize, year: &mut Year) {
        let code = period(m);
        self.0.month.clone_from(&code);
        self.0.open_month(&code);
        if std::mem::take(&mut year.accrued) {
            // Last month's accrual was reversed on the first.
            self.0.moves(&[("6200", -410_00), ("2200", 410_00)]);
        }
        self.billed_and_paid(
            "LANDLORD",
            (&format!("R-{m:02}"), &day(m, 1)),
            r#"amount="3200.00 USD" account=6000 item=rent"#,
            (&format!("CHK-{}", 100 + m), &day(m, 5)),
        );
        if m == 1 {
            self.buy_the_policy_and_the_laptop();
        }
        self.retainer(m, year);
        self.client_hours(m);
        self.payroll(m);
        self.euro_work(m, year);
        if m.is_multiple_of(3) {
            self.quarter_end(m, year);
        }
        if m > 1 && m % 3 == 1 {
            // The real bill for the month that was accrued.
            self.billed_and_paid(
                "POWER",
                (&format!("PW-{m:02}"), &day(m, 9)),
                r#"amount="418.20 USD" account=6200 item=power"#,
                (&format!("CHK-{}", 300 + m), &day(m, 16)),
            );
        }
        match m {
            2 => self.february(year),
            4 => self
                .0
                .agent_drafts_a_bill("LAPTOPS", "OM-4590", &day(4, 10)),
            6 => self.late_april_bill(),
            // The bank statement gives the fee that was keyed wrong.
            8 => self.0.restate_february(
                &year.mistyped_fee,
                (
                    "WrongAmount",
                    "The bank statement of 27 February shows a fee of 45.00, not 54.00\n",
                ),
                &[("1010", 9_00), ("6800", -9_00)],
            ),
            9 => self.sell_the_laptop(),
            _ => {}
        }
        self.month_end(m);
        self.0.ties(&last_day(m));
        self.0.close_period(&code);
    }

    /// Enter a bill and pay it: its line says how much and for what.
    fn billed_and_paid(
        &mut self,
        vendor: &str,
        (number, date): (&str, &str),
        line: &str,
        (payment, paid_on): (&str, &str),
    ) {
        let amount = line.split('"').nth(1).map(cents).expect("an amount");
        let account = line
            .split_once("account=")
            .and_then(|(_, rest)| rest.split(' ').next())
            .expect("an account");
        let bill = self.0.bill(vendor, number, date, line);
        self.0.pay(vendor, payment, paid_on, &bill, amount);
        self.0.moves(&[(account, amount), ("1010", -amount)]);
    }

    fn buy_the_policy_and_the_laptop(&mut self) {
        let firm = &mut self.0;
        for (vendor, number, date, line, schedule, cost) in [
            (
                "INSURER",
                "POL-7781",
                day(1, 2),
                r#"amount="2500.00 USD" account=1400 item=policy"#,
                "POLICY-2025 --kind amortization --periods 12 --expense 6300 --accumulated 1410",
                2_500_00,
            ),
            (
                "LAPTOPS",
                "OM-4410",
                day(1, 3),
                r#"amount="3600.00 USD" account=1510 item=laptop"#,
                "LAPTOP-1 --kind depreciation --periods 36 --expense 6700 --accumulated 1590",
                3_600_00,
            ),
        ] {
            let bill = firm.bill_command(vendor, number, &date, line);
            let bought = word(&firm.fa(&format!("{bill} --due-date 2025-02-01")), "vid");
            firm.pay(vendor, &format!("CHK-{number}"), &day(1, 7), &bought, cost);
            // Leg 0 of a bill is the payable, leg 1 what was bought.
            firm.fa(&format!(
                "schedule asset create {schedule} --acquisition {bought} --leg 1 \
                 --first-period FY2025-P01 --salvage '0.00 USD' --rounding-law HalfEven \
                 --date {date} --key {number}"
            ));
        }
        firm.moves(&[("1400", 2_500_00), ("1510", 3_600_00), ("1010", -6_100_00)]);
    }

    /// 6,000.00 plus 8.25 percent tax each month, collected on the twentieth.
    fn retainer(&mut self, m: usize, year: &mut Year) {
        let firm = &mut self.0;
        let invoice = firm.invoice(
            "ARDEN",
            &format!("INV-{m:03}"),
            &day(m, 8),
            RETAINER,
            "--receivable 1200",
        );
        firm.moves(&[("1200", 6_495_00), ("4100", -6_000_00), ("2300", -495_00)]);
        year.sales_tax += 495_00;
        let number = format!("ACH-{m:02}");
        if m == 6 {
            // Arden pays 95.00 too little and the partner writes it off.
            firm.collect(
                "ARDEN",
                &number,
                &day(m, 20),
                6_400_00,
                &format!(
                    "--receivable 1200 --applies '{invoice}:0=6495.00 USD' \
                     --difference 'kind=Writeoff account=6850 amount=\"95.00 USD\"'"
                ),
            );
            firm.moves(&[("1010", 6_400_00), ("6850", 95_00), ("1200", -6_495_00)]);
            return;
        }
        let mut owed = 6_495_00;
        if m == 5 {
            // Two hours are credited: 300.00 and the 24.75 of tax on them.
            firm.invoice(
                "ARDEN",
                "CN-001",
                &day(m, 14),
                r#"amount="300.00 USD" tax_amount="24.75 USD" tax_account=2300 account=4500 item=credit"#,
                &format!("--receivable 1200 --credit-against {invoice}"),
            );
            firm.moves(&[("4500", 300_00), ("2300", 24_75), ("1200", -324_75)]);
            year.sales_tax -= 24_75;
            owed -= 324_75;
        }
        firm.collect(
            "ARDEN",
            &number,
            &day(m, 20),
            owed,
            &format!("--receivable 1200 --applies {invoice}"),
        );
        firm.moves(&[("1010", owed), ("1200", -owed)]);
    }

    /// 80.00 hours at 150.00, recorded as an event; the rule posts the fee
    /// and the hours in one entry, and the invoice bills it.
    fn client_hours(&mut self, m: usize) {
        let firm = &mut self.0;
        let date = day(m, 25);
        let sheet = firm.doc(
            &format!("timesheet-{m:02}.csv"),
            "Spreadsheet",
            &format!("Client,Hours,Rate\nBRISK,80.00,150.00\nMonth,{date}\n"),
        );
        firm.fa(&format!(
            "event record --code TIME-{m:02} --kind sale --occurred-on {date} --evidence {sheet} \
             --participant BRISK --resource 'fee:12000.00 USD' --resource 'hours:80.00 HOUR'"
        ));
        firm.fa(&format!("rule derive --event TIME-{m:02}"));
        let invoice = firm.invoice(
            "BRISK",
            &format!("TM-{m:03}"),
            &day(m, 26),
            r#"amount="12000.00 USD" account=1210 item=time"#,
            "--receivable 1200",
        );
        firm.collect(
            "BRISK",
            &format!("WIRE-{m:02}"),
            &day(m, 28),
            12_000_00,
            &format!("--receivable 1200 --applies {invoice}"),
        );
        firm.moves(&[("1010", 12_000_00), ("4100", -12_000_00)]);
        firm.shows_hours(m, 80);
        firm.met.insert("rules_that_post_from_events");
    }

    /// Two people on one salary, and 7.65 percent employer tax.
    fn payroll(&mut self, m: usize) {
        let firm = &mut self.0;
        let salary = |who: &str| {
            format!(r#"{{"side":"debit","account":"6100","party":"{who}","amount":"5000.00 USD"}}"#)
        };
        firm.post(
            &format!("payroll-2025-{m:02}"),
            &day(m, 28),
            &[
                salary("EMP-ROSS"),
                salary("EMP-IBE"),
                leg("debit", "6150", 765_00),
                leg("credit", "2400", 765_00),
                leg("credit", "1010", 10_000_00),
            ],
            "Spreadsheet",
            "",
        );
        firm.moves(&[
            ("6100", 10_000_00),
            ("6150", 765_00),
            ("2400", -765_00),
            ("1010", -10_000_00),
        ]);
        firm.enter(
            &format!("payroll-tax-2025-{m:02}"),
            &day(m, 28),
            "BankStatement",
            &[("2400", 765_00), ("1010", -765_00)],
        );
        firm.met.insert("payroll_equal_salaries");
    }

    /// 8,000.00 euro invoiced each quarter at 1.05, valued at 1.04 and 1.08,
    /// and collected two months later at 1.10.
    fn euro_work(&mut self, m: usize, year: &mut Year) {
        let firm = &mut self.0;
        if m % 3 == 1 {
            let rate = firm.rate("spot_close", &day(m, 15), 105);
            let invoice = firm.invoice(
                "KOELN",
                &format!("KO-{m:02}"),
                &day(m, 15),
                r#"amount="8000.00 EUR" account=4110 item=study"#,
                &format!("--receivable 1205 --fx-rate {rate} --fx-law SpotClose"),
            );
            year.euro_due.insert(m + 2, invoice);
            firm.moves(&[("1205", 8_400_00), ("4110", -8_400_00)]);
        }
        if let Some(invoice) = year.euro_due.remove(&m) {
            let rate = firm.rate("settlement", &day(m, 18), 110);
            firm.collect(
                "KOELN",
                &format!("SEPA-{m:02}"),
                &day(m, 18),
                8_800_00,
                &format!(
                    "--receivable 1205 --applies '{invoice}:0=8000.00 EUR' --fx-rate {rate} \
                     --fx-law SettlementAllocatedCarrying --conversion 3900 --realized-fx 4710"
                ),
            );
            // 8,800.00 for what was booked at 8,400.00: 400.00 is realized,
            // and the 240.00 of valuation so far is released.
            firm.moves(&[("1010", 8_800_00), ("1205", -8_400_00), ("4710", -400_00)]);
            firm.moves(&[("1206", -240_00), ("4700", 240_00)]);
            firm.met.insert("foreign_receipts_and_revaluation");
        }
    }

    fn quarter_end(&mut self, m: usize, year: &mut Year) {
        let firm = &mut self.0;
        firm.accrue(
            m,
            "6200",
            410_00,
            &format!("Meter reading for month {m}: 410.00 used and not yet billed"),
        );
        year.accrued = true;

        // The quarter's sales tax goes to the state.
        let due = std::mem::take(&mut year.sales_tax);
        firm.enter(
            &format!("sales-tax-2025-Q{}", m / 3),
            &day(m, 28),
            "BankStatement",
            &[("2300", due), ("1010", -due)],
        );
    }

    fn month_end(&mut self, m: usize) {
        let firm = &mut self.0;
        let code = period(m);
        let memo = firm.doc(
            &format!("month-end-{m:02}.txt"),
            "Workpaper",
            &format!("Month-end charges for {code}\n"),
        );
        firm.fa(&format!(
            "amortize --schedule POLICY-2025 --period {code} --key policy-{m:02} \
             --evidence D:{memo}"
        ));
        let passed = i64::try_from(m).expect("a month");
        let used = share(2_500_00, passed, 12) - share(2_500_00, passed - 1, 12);
        firm.moves(&[("6300", used), ("1410", -used)]);
        if m <= 8 {
            firm.fa(&format!(
                "depreciate --schedule LAPTOP-1 --period {code} --key laptop-{m:02} \
                 --evidence D:{memo}"
            ));
            firm.moves(&[("6700", 100_00), ("1590", -100_00)]);
        }
        // An open euro invoice is valued at 1.04 in its own month and at 1.08
        // in the next: 80.00 down, then 320.00 up.
        match m % 3 {
            1 => firm.revalue(m, 104, -80_00),
            2 => firm.revalue(m, 108, 320_00),
            _ => {}
        }
    }

    // ---- what happens once

    fn february(&mut self, year: &mut Year) {
        let firm = &mut self.0;
        // The bank charged 45.00 and it is keyed as 54.00; August finds out.
        year.mistyped_fee = firm.enter(
            "bank-fee-02",
            &day(2, 27),
            "BankStatement",
            &[("6800", 54_00), ("1010", -54_00)],
        );
        let copy = firm.doc(
            "invoice-copy.txt",
            "Invoice",
            "Invoice INV-002, paper copy\n",
        );
        let again = format!(
            "invoice --party ARDEN --number INV-002 --date 2025-02-08 --receivable 1200 \
             --line '{RETAINER}' --evidence {copy} --as partner"
        );
        firm.entered_again(&again, "INV-002");
    }

    /// A bill of 28 April arrives in June. April is closed, so the bill is
    /// refused there, and entered under its own number in the open month.
    fn late_april_bill(&mut self) {
        let line = r#"amount="150.00 USD" account=6200 item=connection"#;
        let april = self.0.bill_command("POWER", "PW-0428", &day(4, 28), line);
        self.0.refused(7, "FA-REF-010", &april);
        self.billed_and_paid(
            "POWER",
            ("PW-0428", &day(6, 12)),
            line,
            ("CHK-306", &day(6, 16)),
        );
    }

    /// Bought for 3,600.00; eight charges of 100.00 leave 2,800.00; sold for
    /// 2,500.00 at a loss of 300.00.
    fn sell_the_laptop(&mut self) {
        let firm = &mut self.0;
        let receipt = firm.doc(
            "laptop-sale.txt",
            "Receipt",
            "Laptop sold on 10 September 2025 for 2,500.00\n",
        );
        firm.fa(&format!(
            "asset dispose --schedule LAPTOP-1 --date 2025-09-10 --final-period none \
             --proceeds '2500.00 USD' --proceeds-account 1010 --gain-loss 4910 \
             --key sell-laptop --evidence D:{receipt}"
        ));
        firm.moves(&[
            ("1510", -3_600_00),
            ("1590", 800_00),
            ("1010", 2_500_00),
            ("4910", 300_00),
        ]);
    }

    // ---- after December

    fn close_the_year(&mut self) {
        let firm = &mut self.0;
        firm.month = "year-end".to_string();
        // Worked out by hand from the papers. Income: 216,000.00 of fees,
        // 33,600.00 of euro fees, 1,600.00 of exchange gains, less 300.00
        // credited and 300.00 lost on the laptop. Costs: rent 38,400.00,
        // policy 2,500.00, salaries 120,000.00, employer tax 9,180.00,
        // utilities 1,814.60, depreciation 800.00, supplies 240.00, bad debt
        // 95.00 and a bank fee of 45.00.
        assert_eq!(firm.income(), 77_525_40);
        assert_eq!(firm.balance("1010"), 247_975_40);
        assert_eq!(firm.balance("2300"), 0, "all sales tax is paid");
        assert_eq!(firm.balance("1400"), -firm.balance("1410"));
        assert_eq!((firm.balance("1510"), firm.balance("1590")), (0, 0));
        // The audit costs 1,500.00.
        assert_eq!(firm.close_the_year(1_500_00, "4110"), 76_025_40);
    }
}

pub(super) fn keep_the_books() {
    let mut consulting = Consulting(Firm::new("consulting"));
    consulting.set_up();
    let firm = &mut consulting.0;
    firm.migrate_opening_balances(&[
        ("1010", "Operating checking", 60_000_00),
        ("3000", "Common stock", -40_000_00),
        ("3200", "Retained earnings", -20_000_00),
    ]);
    firm.load_the_year_before(|month| {
        let fees = 30_000_00 + 100_00 * month;
        vec![
            ("1010", fees - 21_500_00),
            ("6000", 3_000_00),
            ("6100", 18_000_00),
            ("6400", 500_00),
            ("4100", -fees),
        ]
    });
    // Fees 12 x 30,000.00 + 100.00 x (1 + ... + 12) = 367,800.00, less costs
    // of 12 x 21,500.00 = 258,000.00, on top of the 20,000.00 brought in.
    assert_eq!(firm.balance("3200"), -129_800_00);
    consulting.activate_the_timesheet_rule();
    let mut year = Year::default();
    for month in 1..=12 {
        consulting.month(month, &mut year);
    }
    consulting.close_the_year();
    let mut firm = consulting.0;
    firm.issue_to_the_lender("income-statement", &[("net_income", 76_025_40, 109_800_00)]);
    let balance_sheet = firm.issue_to_the_lender(
        "balance-sheet",
        &[
            ("equity", 245_825_40, 169_800_00),
            ("unclosed_earnings", 0, 0),
            ("balance_check", 0, 0),
        ],
    );
    firm.audit();
    if let Some(certificate) = balance_sheet {
        firm.prove(&[("balance-sheet", &certificate)]);
    }
    firm.finish(&[
        "accruals_that_reverse",
        "asset_bought_depreciated_sold",
        "audit_procedures_and_offline_bundle",
        "comparative_annual_statements_issued",
        "prepaid_expense_schedule",
        "prior_year_summaries",
        "returns_and_write_offs",
        "sales_tax",
    ]);
}
