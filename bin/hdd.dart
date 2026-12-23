// hdd: alias of `hd serve` (same options and arguments).
import "hd.dart" as hd;

Future<void> main(List<String> args) => hd.main(<String>["serve", ...args]);
