//! Two companies keep their books for a year with `fa` alone and report as one
//! group (fa-r8zg.50).
//!
//! Meridian Books sells books, and a grant pays for its reading programme: GEN
//! and READ are two funds in one bank account, and every posting names its own.
//! In January the firm founds a publisher in Germany and owns 80 percent of it.
//! The publisher keeps a euro book of its own and buys editing from its parent;
//! a third book adds the two up every month. The rules are those of the
//! consulting firm's year: papers never change to fit.

// Cents are written behind the thousands: `6_495_00` is 6,495.00, and
// `6_495_64` is no `i64` suffix with its `i` forgotten.
#![allow(clippy::inconsistent_digit_grouping, clippy::mistyped_literal_suffixes)]

use fa_cli::json::Json;

use super::bank_feed::Bank;
use super::firm::{
    Firm, day, entry, field, last_day, leg, list, other_leg, period, said, share, usd, word,
};

/// The accounts Meridian Books adds to the shipped chart.
const OWN_ACCOUNTS: [&str; 12] = [
    r#"{"code":"1205","name":"Due from Meridian Verlag, euro","type":"Asset","unit":"EUR","parent":"1","roles":["receivable"]}"#,
    r#"{"code":"1206","name":"Due from Meridian Verlag, valuation","type":"Asset","unit":"USD","parent":"1","roles":["receivable"]}"#,
    r#"{"code":"1210","name":"Card processor clearing","type":"Asset","unit":"USD","parent":"1","roles":["other_current_asset"]}"#,
    r#"{"code":"1410","name":"Prepaid expenses used","type":"Asset","unit":"USD","parent":"1","normal_balance":"credit","roles":["other_current_asset"]}"#,
    r#"{"code":"1550","name":"Investment in Meridian Verlag","type":"Asset","unit":"USD","parent":"1"}"#,
    r#"{"code":"3900","name":"Currency conversion","type":"Equity","unit":"any-currency","parent":"3"}"#,
    r#"{"code":"4010","name":"Editing for Meridian Verlag, euro","type":"Revenue","unit":"EUR","parent":"4"}"#,
    r#"{"code":"4020","name":"Grants","type":"Revenue","unit":"USD","parent":"4"}"#,
    r#"{"code":"4700","name":"Unrealized exchange difference","type":"Revenue","unit":"USD","parent":"4","roles":["other_income"]}"#,
    r#"{"code":"4710","name":"Realized exchange difference","type":"Revenue","unit":"USD","parent":"4","roles":["other_income"]}"#,
    r#"{"code":"4910","name":"Gain or loss on equipment sold","type":"Revenue","unit":"USD","parent":"4","roles":["other_income"]}"#,
    r#"{"code":"6850","name":"Bad debts","type":"Expense","unit":"USD","parent":"6"}"#,
];

const PARTIES: [(&str, &str, &str); 9] = [
    ("SCHOOL", "Customer", "Elm Street School"),
    ("CLUB", "Customer", "Riverside Reading Club"),
    ("VERLAG", "Customer", "Meridian Verlag GmbH"),
    ("INSURER", "Vendor", "Harbor Mutual"),
    ("READWELL", "Vendor", "Readwell Software"),
    ("VANS", "Vendor", "Metro Vans"),
    ("PAPERS", "Vendor", "Quill Office Supply"),
    ("EMP-A", "Employee", "Ana Reyes"),
    ("EMP-B", "Employee", "Bo Lindqvist"),
];

/// Nothing is posted to these accounts without a fund.
const BY_FUND: [&str; 31] = [
    "1010", "1200", "1205", "1206", "1210", "1400", "1410", "1530", "1550", "1590", "2000", "2200",
    "2300", "3200", "4000", "4010", "4020", "4500", "4700", "4710", "4910", "5000", "6000", "6100",
    "6300", "6400", "6500", "6600", "6700", "6800", "6850",
];

/// The day's takings at the till: books for the general fund, reading kits for
/// the programme. The state wants 8.25 percent of both.
const TILL_RULE: &str = r#"rule till v1 for event Sale {
  let books = event.resource("books", "USD")
  let kits = event.resource("kits", "USD")
  let tax_books = books * 825 / 10000 round HalfEven
  let tax_kits = kits * 825 / 10000 round HalfEven
  debit "1210" books + tax_books dims { fund = "GEN" }
  credit "4000" books dims { fund = "GEN" }
  credit "2300" tax_books dims { fund = "GEN" }
  debit "1210" kits + tax_kits dims { fund = "READ" }
  credit "4000" kits dims { fund = "READ" }
  credit "2300" tax_kits dims { fund = "READ" }
}
"#;

/// Where the parent's accounts stand in the group's report.
const PARENT_IN_THE_GROUP: [(&str, &str); 30] = [
    ("1010", "1000"),
    ("1200", "1200"),
    ("1205", "1700"),
    ("1206", "1700"),
    ("1210", "1200"),
    ("1400", "1200"),
    ("1410", "1200"),
    ("1530", "1300"),
    ("1550", "1500"),
    ("1590", "1300"),
    ("2000", "2000"),
    ("2300", "2000"),
    ("3200", "3100"),
    ("3900", "3300"),
    ("4000", "4000"),
    ("4010", "4800"),
    ("4020", "4000"),
    ("4500", "4000"),
    ("4700", "4700"),
    ("4710", "4700"),
    ("4910", "4000"),
    ("5000", "5000"),
    ("6000", "5000"),
    ("6100", "5000"),
    ("6300", "5000"),
    ("6400", "5000"),
    ("6600", "5000"),
    ("6700", "5000"),
    ("6800", "5000"),
    ("6850", "5000"),
];

const PUBLISHER_IN_THE_GROUP: &str = r#""1000":"1000","2000":"2800","3000":"3000","3100":"3100","4000":"4000","5000":"5000","5800":"5800""#;

const GROUP_CHART: &str = r#"{"accounts":[
{"code":"1000","name":"Cash","type":"Asset","unit":"USD"},
{"code":"1200","name":"Receivables and other","type":"Asset","unit":"USD"},
{"code":"1300","name":"Equipment","type":"Asset","unit":"USD"},
{"code":"1500","name":"Investment","type":"Asset","unit":"USD","roles":["investment_in_subsidiary"]},
{"code":"1700","name":"Due from the group","type":"Asset","unit":"USD","roles":["intercompany"]},
{"code":"2000","name":"Payables and taxes","type":"Liability","unit":"USD"},
{"code":"2800","name":"Due to the group","type":"Liability","unit":"USD","roles":["intercompany"]},
{"code":"3000","name":"Capital","type":"Equity","unit":"USD","roles":["contributed_capital"]},
{"code":"3100","name":"Earnings kept","type":"Equity","unit":"USD","roles":["retained_earnings"]},
{"code":"3200","name":"Minority interest","type":"Equity","unit":"USD","roles":["noncontrolling_interest"]},
{"code":"3300","name":"Translation difference","type":"Equity","unit":"USD"},
{"code":"4000","name":"Income","type":"Revenue","unit":"USD"},
{"code":"4700","name":"Exchange differences","type":"Revenue","unit":"USD"},
{"code":"4800","name":"Services to the group","type":"Revenue","unit":"USD","roles":["intercompany_activity"]},
{"code":"5000","name":"Expense","type":"Expense","unit":"USD"},
{"code":"5800","name":"Services from the group","type":"Expense","unit":"USD","roles":["intercompany_activity"]},
{"code":"5900","name":"Minority share of income","type":"Expense","unit":"USD","roles":["noncontrolling_interest_income"]}]}"#;

const PUBLISHER_CHART: &str = r#"{"accounts":[
{"code":"1000","name":"Bankguthaben","type":"Asset","unit":"EUR","roles":["cash"]},
{"code":"2000","name":"Verbindlichkeiten","type":"Liability","unit":"EUR","roles":["payable"]},
{"code":"3000","name":"Stammkapital","type":"Equity","unit":"EUR","roles":["contributed_capital"]},
{"code":"3100","name":"Gewinnvortrag","type":"Equity","unit":"EUR","roles":["retained_earnings"]},
{"code":"4000","name":"Umsatz","type":"Revenue","unit":"EUR"},
{"code":"5000","name":"Aufwand","type":"Expense","unit":"EUR"},
{"code":"5800","name":"Lektorat der Mutter","type":"Expense","unit":"EUR"}]}"#;

/// The euro on each month's last day and on average, in cents of a dollar.
const EURO: [(u32, u32); 12] = [
    (104, 104),
    (104, 104),
    (108, 106),
    (107, 108),
    (109, 108),
    (111, 110),
    (112, 112),
    (110, 111),
    (109, 109),
    (111, 110),
    (110, 110),
    (112, 111),
];

/// What each fund holds in cash at each month's end, GEN first. These figures
/// and those below come from a calculation of their own over the papers.
const CASH: [(i64, i64); 12] = [
    (44_178_94, 22_047_39),
    (42_550_40, 21_464_55),
    (41_926_14, 20_218_21),
    (40_241_41, 18_968_62),
    (38_566_21, 17_724_04),
    (36_900_53, 16_484_45),
    (35_244_38, 15_249_86),
    (33_597_77, 14_020_28),
    (31_960_69, 22_695_69),
    (30_333_13, 21_476_10),
    (28_715_10, 20_261_51),
    (27_106_61, 19_051_92),
];

/// The group each month without what its companies did for each other: revenue
/// and expenses of the month, the minority's share among the expenses; assets
/// and debts at its end; the translation difference and the minority's part of
/// the equity so far.
const GROUP: [[i64; 6]; 12] = [
    [31_021_00, 9_072_34, 93_388_08, 416_22, 100_00, 2_163_20],
    [5_930_00, 9_123_36, 90_000_95, 318_45, 110_00, 2_059_20],
    [6_231_00, 9_147_28, 87_629_35, 327_93, 518_00, 2_268_00],
    [6_366_00, 9_441_76, 84_834_03, 569_17, 406_00, 2_396_80],
    [6_489_00, 9_223_83, 82_505_25, 570_42, 638_00, 2_616_00],
    [6_660_00, 9_279_50, 80_333_98, 571_65, 887_00, 2_863_80],
    [6_835_00, 9_335_97, 78_187_24, 572_88, 1_016_00, 3_113_60],
    [6_936_00, 9_341_64, 75_738_05, 574_13, 727_00, 3_300_00],
    [6_508_00, 9_129_51, 73_229_38, 575_37, 577_00, 3_531_60],
    [7_175_00, 8_839_38, 71_844_23, 576_60, 899_00, 3_552_00],
    [7_270_00, 9_191_85, 70_071_61, 577_83, 739_00, 3_828_00],
    [7_470_00, 9_232_32, 69_006_53, 579_07, 1_102_00, 4_233_60],
];

const PAYOUT: &str = "STRIPE TRANSFER MERIDIAN BOOKS";
const RENT: &str = "ACH DEBIT FIFTH STREET PROP RENT";
const KITS: &str =
    r#"qty=40 unit_price="20.00 USD" item=kit tax_amount="66.00 USD" tax_account=2300"#;
const KITS_BACK: &str =
    r#"qty=5 unit_price="20.00 USD" item=kit tax_amount="8.25 USD" tax_account=2300"#;

/// One leg of an entry, as the group's manifest names it.
struct Named {
    entry: String,
    digest: String,
    leg: usize,
}

impl Named {
    fn new(firm: &mut Firm, entry: &str, leg: usize) -> Self {
        let shown = firm.fa(&format!("entry show {entry}"));
        Self {
            entry: entry.to_string(),
            digest: word(&shown, "entry_digest"),
            leg,
        }
    }

    fn fields(&self, prefix: &str) -> String {
        format!(
            r#""{prefix}entry":"{}","{prefix}entry_digest":"{}","{prefix}leg":{}"#,
            self.entry, self.digest, self.leg
        )
    }
}

/// What one company did for the other: a leg in the parent's book, and the leg
/// in the publisher's book that answers it.
struct Pair {
    key: String,
    parent: Named,
    publisher: Named,
}

struct Group {
    firm: Firm,
    bank: Bank,
    school: String,
    club: String,
    /// The book supplier's entry of February.
    supplies: String,
    /// The editing invoice that the publisher still owes, in both books.
    editing: (String, String),
    /// The ids of the parent's and the publisher's book.
    books: [String; 2],
    /// The euro rate of the day the publisher was founded, in its own book.
    founded_at: String,
    /// Everything between the two companies so far.
    trade: Vec<Pair>,
    /// A payment between them that no manifest has named yet.
    forgotten: Option<Pair>,
    /// The months already consolidated, as the next one names them.
    history: Vec<String>,
}

impl Group {
    fn set_up(&mut self) {
        let firm = &mut self.firm;
        firm.fa(
            "book create --name 'Meridian Books' --base-unit USD --calendar monthly \
             --time-zone UTC --entity 'MER:Meridian Books' --opening-date 2024-01-01",
        );
        firm.fa("chart import --template us-gaap-smb");
        firm.open_accounts(&OWN_ACCOUNTS);
        firm.add_years_and_people(&PARTIES);
        firm.fa("dimension add fund GEN --name 'General fund'");
        firm.fa("dimension add fund READ --name 'Reading programme, restricted'");
        for account in BY_FUND {
            firm.fa(&format!("dimension require fund {account}"));
        }
        firm.route_the_close(&["4020", "4700", "4710", "4910", "6850"], "4010");
        firm.by_fund = true;
        firm.owner = "GEN";
    }

    /// The publisher's own book, and a third one that holds only the group.
    fn open_the_other_books(&mut self) {
        let firm = &mut self.firm;
        firm.file("publisher-chart.json", PUBLISHER_CHART);
        firm.file("group-chart.json", GROUP_CHART);
        firm.file(
            "meridian.json",
            r#"{"code":"MERIDIAN","kind":"Vendor","name":"Meridian Books"}"#,
        );
        self.books[0] = word(&firm.fa("book info"), "book_id");
        self.books[1] = firm.in_book("gmbh", |company| {
            company.fa(
                "book create --name 'Meridian Verlag GmbH' --base-unit EUR --calendar monthly \
                 --entity 'MV:Meridian Verlag GmbH'",
            );
            company.fa("chart import publisher-chart.json");
            company.fa("period create --fiscal-year 2025");
            company.fa("party add meridian.json");
            word(&company.fa("book info"), "book_id")
        });
        firm.in_book("group", |group| {
            group.fa(
                "book create --name 'Meridian group' --base-unit USD --calendar monthly \
                 --entity 'P:Meridian Books' --entity 'S:Meridian Verlag GmbH'",
            );
            group.fa("chart import group-chart.json");
            group.fa("period create --fiscal-year 2025");
            group.fa(
                "party relate P S --kind owns --basis equity_voting --valid-from 2025-01-02 \
                 --pct 8000/10000",
            );
            for who in ["controller", "partner"] {
                group.fa(&format!(
                    "principal key add --sign-key {who}.signing-key --as {who}"
                ));
            }
        });
    }

    fn month(&mut self, m: usize) {
        let code = period(m);
        self.firm.month.clone_from(&code);
        // What last month's sales took for the state.
        let tax = ["GEN", "READ"].map(|fund| -self.firm.held(fund, "2300"));
        self.firm.open_month(&code);
        for other in ["gmbh", "group"] {
            self.firm.in_book(other, |book| book.open_month(&code));
        }
        self.regular_payments(m, tax);
        match m {
            1 => self.january(),
            2 => self.february(),
            3 => self.the_publisher_pays(),
            4 => self.firm.agent_drafts_a_bill("PAPERS", "Q-81", &day(4, 10)),
            8 => self.firm.restate_february(
                &self.supplies,
                (
                    "WrongAccount",
                    "The book supplier explains its bill of 10 February: 180.00 of it are flyers\n",
                ),
                &[("6600", 180_00), ("5000", -180_00)],
            ),
            9 => self.the_van_is_sold(),
            10 => self.edit_for_the_publisher(&day(10, 14), "IC-2", "1500.00 EUR", (110, 1_650_00)),
            _ => {}
        }
        self.takings(m);
        self.month_end(m);
        // The publisher still owes 1,000.00 or 1,500.00 euro. The first was
        // booked at 1.05, the second at 1.10.
        let change = match m {
            2 => -10_00,
            10 => 15_00,
            11 => -15_00,
            12 => 30_00,
            _ => 0,
        };
        if change != 0 {
            self.firm.revalue(m, EURO[m - 1].0, change);
        }
        let (general, reading) = CASH[m - 1];
        for (fund, papers) in [("GEN", general), ("READ", reading)] {
            assert_eq!(self.firm.held(fund, "1010"), papers, "{fund} after {code}");
        }
        self.firm.ties(&last_day(m));
        self.bank.reconcile(&mut self.firm, m);
        self.firm.close_period(&code);
        self.the_publishers_month(m);
        self.consolidate(m);
    }

    /// The rent by a standing order that the bank and the books call the same,
    /// books and kits from the supplier, and last month's sales tax. The last
    /// two are one payment for both funds.
    fn regular_payments(&mut self, m: usize, [general, reading]: [i64; 2]) {
        let (firm, date) = (&mut self.firm, day(m, 3));
        let paid = firm.post(
            &format!("rent-{m:02}"),
            &date,
            &[
                leg("debit", "6000", 1_200_00),
                said(&leg("credit", "1010", 1_200_00), RENT),
            ],
            "BankStatement",
            "",
        );
        firm.moves(&[("6000", 1_200_00), ("1010", -1_200_00)]);
        self.bank.moves(&date, RENT, -1_200_00, &entry(&paid));
        let supplies = self.bank.enters(
            firm,
            &format!("supplies-{m:02}"),
            &day(m, 10),
            &[
                ("5000", 1_100_00),
                ("1010", -1_100_00),
                ("READ:5000", 200_00),
                ("READ:1010", -200_00),
            ],
            "ACH DEBIT HARBOR BOOK SUPPLY",
        );
        if m == 2 {
            self.supplies = supplies;
        }
        if m > 1 {
            self.bank.enters(
                firm,
                &format!("sales-tax-{m:02}"),
                &day(m, 20),
                &[
                    ("2300", general),
                    ("1010", -general),
                    ("READ:2300", reading),
                    ("READ:1010", -reading),
                ],
                "STATE REVENUE EFT 88120",
            );
            firm.met.insert("sales_tax");
        }
    }

    /// Two days at the till go in as events, and the rule posts them. The card
    /// processor pays for both in one sum and keeps 2.9 percent and 0.30, which
    /// the general fund bears.
    fn takings(&mut self, m: usize) {
        let month = i64::try_from(m).expect("a month");
        let firm = &mut self.firm;
        let (mut general, mut reading) = (0, 0);
        for (on, books, kits) in [
            (12, 1_500_00 + 10_00 * month, 400_00),
            (22, 1_800_00, 230_00 + 5_00 * month),
        ] {
            let (date, code) = (day(m, on), format!("TILL-{m:02}{on:02}"));
            let tape = firm.doc(
                &format!("{code}.txt"),
                "Receipt",
                &format!("{code} {date}: books {}, kits {}\n", usd(books), usd(kits)),
            );
            firm.fa(&format!(
                "event record --code {code} --kind sale --occurred-on {date} --evidence {tape} \
                 --resource 'books:{}' --resource 'kits:{}'",
                usd(books),
                usd(kits)
            ));
            firm.fa(&format!("rule derive --event {code}"));
            let (tax_books, tax_kits) = (share(books, 825, 10_000), share(kits, 825, 10_000));
            firm.moves(&[
                ("1210", books + tax_books),
                ("4000", -books),
                ("2300", -tax_books),
                ("READ:1210", kits + tax_kits),
                ("READ:4000", -kits),
                ("READ:2300", -tax_kits),
            ]);
            general += books + tax_books;
            reading += kits + tax_kits;
        }
        firm.met.insert("rules_that_post_from_events");
        let fee = share(general + reading, 29, 1_000) + 30;
        self.bank.enters(
            firm,
            &format!("payout-{m:02}"),
            &day(m, 26),
            &[
                ("1010", general - fee),
                ("6800", fee),
                ("1210", -general),
                ("READ:1010", reading),
                ("READ:1210", -reading),
            ],
            PAYOUT,
        );
    }

    /// Each fund pays one person, in a single transfer, and bears the month's
    /// part of what it has paid ahead. The van is charged until it is sold.
    fn month_end(&mut self, m: usize) {
        let (firm, date) = (&mut self.firm, day(m, 28));
        let legs = [
            other_leg("debit", "6100", "2600.00 USD", Some("EMP-A")),
            leg("credit", "1010", 2_600_00),
            firm.owned(
                &other_leg("debit", "6100", "1700.00 USD", Some("EMP-B")),
                "READ",
            ),
            firm.owned(&leg("credit", "1010", 1_700_00), "READ"),
        ];
        let paid = firm.post(&format!("payroll-{m:02}"), &date, &legs, "Spreadsheet", "");
        firm.moves(&[
            ("6100", 2_600_00),
            ("1010", -2_600_00),
            ("READ:6100", 1_700_00),
            ("READ:1010", -1_700_00),
        ]);
        self.bank
            .moves(&date, "ACH PAYROLL MERIDIAN", -4_300_00, &entry(&paid));

        let code = period(m);
        let memo = firm.doc(
            &format!("month-end-{m:02}.txt"),
            "Workpaper",
            &format!("Month-end charges for {code}\n"),
        );
        let mut charges = vec![
            ("amortize", "POLICY", ["6300", "1410"], 210_00),
            ("amortize", "LICENCE", ["READ:6400", "READ:1410"], 95_00),
        ];
        if m <= 8 {
            charges.push(("depreciate", "VAN", ["READ:6700", "READ:1590"], 200_00));
        }
        for (verb, schedule, [expense, used], cents) in charges {
            firm.fa(&format!(
                "{verb} --schedule {schedule} --period {code} --key {schedule}-{m:02} \
                 --evidence D:{memo}"
            ));
            firm.moves(&[(expense, cents), (used, -cents)]);
        }
    }

    // ---- the parent's own year

    fn january(&mut self) {
        self.bank.enters(
            &mut self.firm,
            "grant",
            &day(1, 2),
            &[("READ:1010", 24_000_00), ("READ:4020", -24_000_00)],
            "WIRE IN ELM FOUNDATION 0102",
        );
        self.firm.met.insert("funds_and_grants");
        // 8,000.00 euro at 1.03. Two teachers bring the other 2,000.00.
        self.bank.enters(
            &mut self.firm,
            "publisher-founded",
            &day(1, 2),
            &[("1550", 8_240_00), ("1010", -8_240_00)],
            "WIRE OUT MERIDIAN VERLAG",
        );
        self.founded_at = self.firm.in_book("gmbh", |company| {
            company.owner = "MV";
            let legs = [
                other_leg("debit", "1000", "10000.00 EUR", None),
                other_leg("credit", "3000", "10000.00 EUR", None),
            ];
            company.post("gmbh-capital", &day(1, 2), &legs, "Contract", "");
            company.rate("spot_close", &day(1, 2), 103)
        });
        self.policy_licence_and_van();

        let firm = &mut self.firm;
        self.school = firm.of("READ", |fund| {
            fund.moves(&[("1200", 866_00), ("4000", -800_00), ("2300", -66_00)]);
            let accounts = "--receivable 1200 --revenue 4000";
            fund.invoice("SCHOOL", "MB-11", &day(1, 22), KITS, accounts)
        });
        self.club = firm.invoice(
            "CLUB",
            "MB-12",
            &day(1, 24),
            r#"amount="300.00 USD" item=books tax_amount="24.75 USD" tax_account=2300"#,
            "--receivable 1200 --revenue 4000",
        );
        firm.moves(&[("1200", 324_75), ("4000", -300_00), ("2300", -24_75)]);
    }

    /// A year's insurance from the general fund; a year's licence and a book
    /// van from the grant.
    fn policy_licence_and_van(&mut self) {
        for (fund, vendor, number, [billed, paid], account, cost, item, schedule) in [
            (
                "GEN",
                "INSURER",
                "HM-1",
                [5, 9],
                "1400",
                2_520_00,
                "insurance",
                "POLICY --kind amortization --periods 12 --salvage '0.00 USD' \
                 --expense 6300 --accumulated 1410",
            ),
            (
                "READ",
                "READWELL",
                "RW-1",
                [6, 14],
                "1400",
                1_140_00,
                "licence",
                "LICENCE --kind amortization --periods 12 --salvage '0.00 USD' \
                 --expense 6400 --accumulated 1410",
            ),
            (
                "READ",
                "VANS",
                "MV-9",
                [7, 16],
                "1530",
                12_000_00,
                "van",
                "VAN --kind depreciation --periods 48 --salvage '2400.00 USD' \
                 --expense 6700 --accumulated 1590",
            ),
        ] {
            let (billed, date) = (day(1, billed), day(1, paid));
            let line = format!(r#"amount="{}" account={account} item={item}"#, usd(cost));
            let paid = self.firm.of(fund, |fund| {
                let bill = fund.bill(vendor, number, &billed, &line);
                let paid = fund.pay(vendor, &format!("W-{number}"), &date, &bill, cost);
                // Leg 0 of a bill is the payable, leg 1 what was bought.
                fund.fa(&format!(
                    "schedule asset create {schedule} --acquisition {bill} --leg 1 \
                     --first-period FY2025-P01 --rounding-law HalfEven --date {billed} \
                     --key {number}"
                ));
                fund.moves(&[(account, cost), ("1010", -cost)]);
                paid
            });
            let words = format!("WIRE OUT {vendor} {number}");
            self.bank.moves(&date, &words, -cost, &paid);
        }
    }

    fn february(&mut self) {
        let school = &self.school;
        let firm = &mut self.firm;
        let copy = firm.doc(
            "invoice-copy.txt",
            "Invoice",
            "Meridian Books MB-11, paper copy\n",
        );
        let again = format!(
            "invoice --party SCHOOL --number mb-11 --date 2025-01-22 --receivable 1200 \
             --revenue 4000 --line '{KITS}' --evidence {copy} --dimension fund=READ --as partner"
        );
        firm.entered_again(&again, "MB-11");

        // Five kits come back. They were sold for the programme, so the general
        // fund cannot take them back.
        let note = firm.doc(
            "credit-refused.txt",
            "Memo",
            "MB-11: five kits came back, for the general fund\n",
        );
        firm.refused(
            3,
            "FA-REF-071",
            &format!(
                "invoice --party SCHOOL --number MB-11-X --date 2025-02-10 --receivable 1200 \
                 --revenue 4500 --credit-against {school}:0 --line '{KITS_BACK}' \
                 --evidence {note} --dimension fund=GEN"
            ),
        );
        let paid = firm.of("READ", |fund| {
            let against = format!("--receivable 1200 --revenue 4500 --credit-against {school}:0");
            fund.invoice("SCHOOL", "MB-11-C", &day(2, 10), KITS_BACK, &against);
            fund.moves(&[("4500", 100_00), ("2300", 8_25), ("1200", -108_25)]);
            fund.moves(&[("1010", 742_75), ("6800", 15_00), ("1200", -757_75)]);
            let applied = format!(
                "--receivable 1200 --applies '{school}:0=757.75 USD' \
                 --difference 'kind=BankCharge account=6800 amount=\"15.00 USD\"'"
            );
            fund.collect("SCHOOL", "WIRE-11", &day(2, 18), 742_75, &applied)
        });
        self.bank
            .moves(&day(2, 18), "WIRE IN ELM STREET SCHOOL", 742_75, &paid);

        // The reading club has closed. It pays 100.00; the rest is written off.
        let paid = firm.collect(
            "CLUB",
            "WIRE-12",
            &day(2, 24),
            100_00,
            &format!(
                "--receivable 1200 --applies '{}:0=324.75 USD' \
                 --difference 'kind=Writeoff account=6850 amount=\"224.75 USD\"'",
                self.club
            ),
        );
        firm.moves(&[("1010", 100_00), ("6850", 224_75), ("1200", -324_75)]);
        self.bank
            .moves(&day(2, 24), "WIRE IN RIVERSIDE FINAL", 100_00, &paid);
        firm.met.insert("returns_and_write_offs");

        self.edit_for_the_publisher(&day(2, 10), "IC-1", "1000.00 EUR", (105, 1_050_00));
    }

    /// The van cost the grant 12,000.00 and eight charges of 200.00. It brings
    /// 9,900.00, and the loss stays with the programme.
    fn the_van_is_sold(&mut self) {
        let firm = &mut self.firm;
        let receipt = firm.doc(
            "van-sale.txt",
            "Receipt",
            "The book van, sold on 24 September 2025 for 9,900.00\n",
        );
        let sold = firm.fa(&format!(
            "asset dispose --schedule VAN --date 2025-09-24 --final-period none \
             --proceeds '9900.00 USD' --proceeds-account 1010 --gain-loss 4910 \
             --key sell-van --evidence D:{receipt}"
        ));
        firm.moves(&[
            ("READ:1530", -12_000_00),
            ("READ:1590", 1_600_00),
            ("READ:1010", 9_900_00),
            ("READ:4910", 500_00),
        ]);
        self.bank
            .moves(&day(9, 24), "WIRE IN VAN SALE", 9_900_00, &entry(&sold));
    }

    // ---- between the two companies

    /// Meridian Books edits a manuscript and bills it in euro. The publisher
    /// enters the bill in its own book on the same day.
    fn edit_for_the_publisher(
        &mut self,
        date: &str,
        number: &'static str,
        euro: &str,
        (rate, dollars): (u32, i64),
    ) {
        let firm = &mut self.firm;
        let rate = firm.rate("spot_close", date, rate);
        let invoice = firm.invoice(
            "VERLAG",
            number,
            date,
            &format!(r#"amount="{euro}" item=editing"#),
            &format!("--receivable 1205 --revenue 4010 --fx-rate {rate}"),
        );
        firm.moves(&[("1205", dollars), ("4010", -dollars)]);
        let bill = firm.in_book("gmbh", |company| {
            company.owner = "MV";
            let line = format!(r#"amount="{euro}" account=5800 item=editing"#);
            company.bill("MERIDIAN", number, date, &line)
        });
        // In both entries leg 0 is what is owed and leg 1 what it is for.
        for (leg, what) in ["owed", "editing"].into_iter().enumerate() {
            let parent = Named::new(firm, &invoice, leg);
            let publisher = firm.in_book("gmbh", |company| Named::new(company, &bill, leg));
            self.trade.push(Pair {
                key: format!("{number}-{what}"),
                parent,
                publisher,
            });
        }
        self.editing = (invoice, bill);
    }

    /// The publisher pays 1,000.00 euro, and the bank credits 1,070.00: 20.00
    /// more than was booked, and the valuation of 10.00 is released.
    fn the_publisher_pays(&mut self) {
        let (date, (invoice, bill)) = (day(3, 20), &self.editing);
        let firm = &mut self.firm;
        let rate = firm.rate("settlement", &date, 107);
        let received = firm.collect(
            "VERLAG",
            "SEPA-31",
            &date,
            1_070_00,
            &format!(
                "--receivable 1205 --applies '{invoice}:0=1000.00 EUR' --fx-rate {rate} \
                 --fx-law SettlementAllocatedCarrying --conversion 3900 --realized-fx 4710"
            ),
        );
        firm.moves(&[
            ("1010", 1_070_00),
            ("1205", -1_050_00),
            ("4710", -20_00),
            ("1206", 10_00),
            ("4700", -10_00),
        ]);
        self.bank
            .moves(&date, "WIRE IN MERIDIAN VERLAG", 1_070_00, &received);
        let paid = firm.in_book("gmbh", |company| {
            company.owner = "MV";
            let paper = company.doc(
                "transfer-31.txt",
                "BankStatement",
                "1.000,00 EUR an Meridian Books\n",
            );
            entry(&company.fa(&format!(
                "payment --party MERIDIAN --number UEB-31 --date {date} --cash 1000 \
                 --payable 2000 --amount '1000.00 EUR' --applies {bill} --evidence {paper}{}",
                company.whose()
            )))
        });
        // Leg 0 of a receipt is the receivable, leg 1 of a payment the payable.
        let parent = Named::new(firm, &received, 0);
        let publisher = firm.in_book("gmbh", |company| Named::new(company, &paid, 1));
        self.forgotten = Some(Pair {
            key: "IC-1-paid".to_string(),
            parent,
            publisher,
        });
    }

    /// The publisher sells a little more each month and spends 1,500.00 euro.
    fn the_publishers_month(&mut self, m: usize) {
        self.firm.in_book("gmbh", |company| {
            company.owner = "MV";
            let sales = format!("{}.00 EUR", 1_800 + 100 * m);
            for (name, on, [debit, credit], euro) in [
                ("sales", 15, ["1000", "4000"], &*sales),
                ("costs", 25, ["5000", "1000"], "1500.00 EUR"),
            ] {
                let legs = [
                    other_leg("debit", debit, euro, None),
                    other_leg("credit", credit, euro, None),
                ];
                let name = format!("gmbh-{name}-{m:02}");
                company.post(&name, &day(m, on), &legs, "BankStatement", "");
            }
            company.close_period(&period(m));
        });
    }

    /// The two members of month `m` as the group's manifest names them: which
    /// book at which moment, where its accounts stand, and its side of
    /// everything between the two.
    fn members(&self, m: usize, at: [&str; 2], [closing, average]: [&str; 2]) -> String {
        let code = period(m);
        let accounts = PARENT_IN_THE_GROUP.map(|(own, group)| format!(r#""{own}":"{group}""#));
        let pairs = |own: fn(&Pair) -> &Named, other: fn(&Pair) -> &Named, book: &str| {
            let pairs: Vec<String> = self
                .trade
                .iter()
                .map(|pair| {
                    format!(
                        r#"{{"pair_key":"{}",{},"counterparty_book_id":"{book}",{}}}"#,
                        pair.key,
                        own(pair).fields(""),
                        other(pair).fields("counterparty_")
                    )
                })
                .collect();
            pairs.join(",")
        };
        format!(
            r#"[{{"entity":"P","book":"book","period":"{code}","known_at":{},"mapping_version":1,"accounts":{{{}}},"intercompany":[{}]}},{{"entity":"S","book":"gmbh","period":"{code}","known_at":{},"mapping_version":1,"accounts":{{{PUBLISHER_IN_THE_GROUP}}},"intercompany":[{}],"translation":{{"cta_account":"3300","historical_rates":["{}"],"closing_rate":"{closing}","average_rate":"{average}"}}}}]"#,
            at[0],
            accounts.join(","),
            pairs(|pair| &pair.parent, |pair| &pair.publisher, &self.books[1]),
            at[1],
            pairs(|pair| &pair.publisher, |pair| &pair.parent, &self.books[0]),
            self.founded_at,
        )
    }

    /// The month of both companies as one: neither the editing nor what is owed
    /// for it is in there, and a fifth of the publisher belongs to others.
    fn consolidate(&mut self, m: usize) {
        let code = period(m);
        let (closing, average) = EURO[m - 1];
        let parent_at = self.firm.head();
        let (closing, average, publisher_at) = self.firm.in_book("gmbh", |company| {
            (
                company.rate("period_close", &last_day(m), closing),
                company.rate("period_average", &last_day(m), average),
                company.head(),
            )
        });
        let (at, rates) = ([&*parent_at, &*publisher_at], [&*closing, &*average]);
        let input = format!("members-{m:02}.json");
        let command = format!("consolidate --period {code} --input {input}");
        let history = self.history.join(",");
        let manifest = |members: &str| match history.as_str() {
            "" => format!(r#"{{"members":{members}}}"#),
            _ => format!(r#"{{"members":{members},"history":[{history}]}}"#),
        };
        if let Some(payment) = self.forgotten.take() {
            // The refusal names the leg that is missing as the manifest needs it.
            let incomplete = manifest(&self.members(m, at, rates));
            self.firm.file(&input, &incomplete);
            let refusal = self
                .firm
                .in_book("group", |group| group.refused(3, "FA-REF-194", &command));
            let fix = word(field(&refusal, "fix"), "text");
            let named = [&payment.parent, &payment.publisher].map(|leg| leg.fields(""));
            self.firm.expect(
                named.iter().any(|leg| fix.contains(leg.as_str())),
                format!("the payment between the companies is not named: {fix}"),
            );
            self.trade.push(payment);
        }
        let members = self.members(m, at, rates);
        self.firm.file(&input, &manifest(&members));
        let [revenue, expense, assets, debts, difference, minority] = GROUP[m - 1];
        let pairs = self.trade.len();
        let group_at = self.firm.in_book("group", |group| {
            let papers = [revenue, expense, assets, debts];
            if let Some(printed) = group.group_shows(&command, papers) {
                let translated = &list(&printed[0], "member_translations")[0];
                let equity = &list(&printed[0], "equity")[0];
                for (what, shown, papers) in [
                    (
                        "translation difference",
                        word(field(translated, "cta"), "ending_cumulative_cta_credit"),
                        difference,
                    ),
                    (
                        "minority's equity",
                        word(equity, "non_controlling_interest_equity"),
                        minority,
                    ),
                ] {
                    group.expect(
                        shown == usd(papers),
                        format!("{what}: papers {}, group {shown}", usd(papers)),
                    );
                }
                let shown = list(&printed[0], "intercompany_pairs").len();
                group.expect(shown == pairs, format!("{shown} of {pairs} pairs"));
                group.met.insert("foreign_subsidiary_consolidated");
                if pairs > 0 {
                    group.met.insert("intercompany");
                }
            }
            group.head()
        });
        self.history.push(format!(
            r#"{{"period":"{code}","known_at":{group_at},"members":{members}}}"#
        ));
    }

    /// December's group report: the partner reads what was left out between the
    /// companies, the controller approves the report, and an outsider who has
    /// none of the three books adds it up again.
    fn sign_the_groups_report(&mut self) {
        self.firm.month = "group".to_string();
        let [parent, publisher] = &self.books;
        self.firm.file(
            "locations.json",
            &format!(r#"{{"{parent}":"book","{publisher}":"gmbh"}}"#),
        );
        self.firm.in_book("group", |group| {
            let command = "consolidate --period FY2025-P12";
            let at = group.head();
            let pinned = format!("{command} --as-known-at {at} --input members-12.json");
            let kept = group.fa(&format!("{pinned} --eliminations retain"));
            let paper = word(field(&kept, "elimination_journal"), "document");
            group.fa(&format!(
                "document attest review {paper} --as partner --sign-key partner.signing-key"
            ));
            let reviewed = group.fa(&format!(
                "{pinned} --eliminations D:{paper} --review-out group.review"
            ));
            let review = format!(
                "{command} --input locations.json --review group.review --digest {}",
                word(&reviewed, "review_digest")
            );
            let planned = group.fa(&format!("{review} --certify --dry-run"));
            let proposal = word(field(&planned, "group_certificate"), "proposal_digest");
            let approval = group.approve(&proposal, "controller");
            group.fa(&format!(
                "{review} --certify --approval {approval} --certificate-out group.cert"
            ));
            let checked = group.fa(&format!("{review} --certificate group.cert"));
            let certificate = field(&checked, "group_certificate");
            group.expect(
                field(certificate, "verified") == &Json::Bool(true),
                format!("the group's certificate: {}", certificate.render()),
            );

            let exported = group.fa(&format!(
                "{review} --output group.run --include-plan --include-sources"
            ));
            let [run, input, plan] = [
                "translation_run_digest",
                "translation_source_input_digest",
                "translation_plan_digest",
            ]
            .map(|digest| word(&exported, digest));
            let companies = group.fa("entity list");
            let stakes: Vec<String> = list(&companies, "entities")
                .iter()
                .filter(|company| word(company, "code") == "S")
                .map(|company| format!("{}:8000", word(company, "vid")))
                .collect();
            group.outsider(
                "group's run",
                &[
                    "multi-book",
                    "group.run",
                    "--require-plan",
                    "--require-sources",
                    "--expect-run-digest",
                    &run,
                    "--expect-input-digest",
                    &input,
                    "--expect-plan-digest",
                    &plan,
                    "--ownership",
                    &stakes.join(","),
                ],
            );
        });
    }

    // ---- after December

    fn close_the_year(&mut self) {
        self.firm.month = "year-end".to_string();
        self.bank.is_reconciled(&mut self.firm);
        // Income: books and kits 49,430.00 less 100.00 returned, the grant
        // 24,000.00, editing 2,700.00, exchange differences 50.00, and 500.00
        // lost on the van. Costs: salaries 51,600.00, goods 15,420.00 without
        // the flyers of 180.00, rent 14,400.00, insurance 2,520.00, bank and
        // cards 1,535.79, the van 1,600.00, licence and supplies 1,380.00, bad
        // debts 224.75.
        assert_eq!(self.firm.income(), -13_280_54);
        for (account, papers) in [
            ("1010", 46_158_53),
            ("1200", 0),
            ("1205", 1_650_00),
            ("1206", 30_00),
            ("1210", 0),
            ("1400", 3_660_00),
            ("1410", -3_660_00),
            ("1530", 0),
            ("1550", 8_240_00),
            ("1590", 0),
            ("2000", -240_00),
            ("2300", -339_07),
        ] {
            assert_eq!(self.firm.balance(account), papers, "{account}");
        }
        let firm = &mut self.firm;
        // The audit costs 900.00, and the general fund pays it.
        assert_eq!(firm.close_the_year(900_00, "4010"), -14_180_54);
        firm.attempt("verify registers --fiscal-year 2025");
    }
}

pub(super) fn keep_the_books() {
    let mut group = Group {
        firm: Firm::new("group"),
        bank: Bank::new("FRB-7003", 68_780_00, PAYOUT, &[RENT]),
        school: String::new(),
        club: String::new(),
        supplies: String::new(),
        editing: Default::default(),
        books: Default::default(),
        founded_at: String::new(),
        trade: Vec::new(),
        forgotten: None,
        history: Vec::new(),
    };
    group.set_up();
    let firm = &mut group.firm;
    firm.migrate_opening_balances(&[
        ("1010", "Checking for general use", 40_000_00),
        ("READ:1010", "Checking for the reading programme", 10_000_00),
        ("3200", "Earnings kept", -40_000_00),
        ("READ:3200", "Programme money not yet spent", -10_000_00),
    ]);
    firm.load_the_year_before(|month| {
        let sales = 6_000_00 + 10_00 * month;
        vec![
            ("1010", sales - 4_700_00),
            ("6100", 3_500_00),
            ("6000", 1_200_00),
            ("4000", -sales),
            ("READ:1010", 200_00),
            ("READ:6400", 800_00),
            ("READ:4020", -1_000_00),
        ]
    });
    // 12 x 1,500.00 + 10.00 x (1 + ... + 12), on top of the 50,000.00.
    assert_eq!(firm.balance("3200"), -68_780_00);
    assert_eq!(firm.balance("1010"), 68_780_00);
    firm.activate_rule("till", TILL_RULE);
    group.open_the_other_books();
    for month in 1..=12 {
        group.month(month);
    }
    group.sign_the_groups_report();
    group.close_the_year();
    let mut firm = group.firm;
    // The foundation that gave the grant reads the statements; `other` is the
    // registered audience for a reader without a name of its own.
    let income = firm.issue(
        "income-statement",
        "other",
        &[("net_income", -14_180_54, 18_780_00)],
    );
    let balance_sheet = firm.issue(
        "balance-sheet",
        "other",
        &[
            ("equity", 54_599_46, 68_780_00),
            ("unclosed_earnings", 0, 0),
            ("balance_check", 0, 0),
        ],
    );
    // The foundation also sees what is left of its grant.
    let programme = firm.report_of_fund("READ");
    firm.audit();
    let certificates: Vec<(&str, &str)> = [
        ("income-statement", income.as_deref()),
        ("balance-sheet", balance_sheet.as_deref()),
        ("reading-programme", programme.as_deref()),
    ]
    .into_iter()
    .filter_map(|(name, certificate)| Some((name, certificate?)))
    .collect();
    firm.prove(&certificates);
    firm.finish(&[
        "asset_bought_depreciated_sold",
        "audit_procedures_and_offline_bundle",
        "comparative_annual_statements_issued",
        "prepaid_expense_schedule",
        "prior_year_summaries",
    ]);
}
