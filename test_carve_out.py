import unittest

import carve_out


class CarveOut(unittest.TestCase):
    def hide(self, selector, **trigger):
        return {"trigger": {"url-filter": ".*", **trigger}, "action": {"type": "css-display-none", "selector": selector}}

    def test_collects_selectors_autoconsent_acts_on(self):
        rules = {"autoconsent": [{
            "name": "x", "prehideSelectors": ["#a", ".b .c"],
            "detectCmp": [{"exists": "#only-exists"}],
            "detectPopup": [{"visible": "  #pop  "}],
            "optOut": [{"waitForThenClick": ["#r1", "#r2"]}, {"if": {"exists": "#cond"}, "then": [{"click": "#t"}]}],
        }]}
        self.assertEqual(carve_out.selectors_from_autoconsent(rules), {"#a", ".b .c", "#pop", "#r1", "#r2", "#t"})

    def test_splits_only_at_top_level_commas(self):
        self.assertEqual(carve_out.split_selector_list('#a, .b:not(.c, .d), [x="1,2"], #e'),
                         ["#a", ".b:not(.c, .d)", '[x="1,2"]', "#e"])

    def test_drops_only_matching_selectors(self):
        rules = [self.hide("#keep, #pop, .other"), self.hide("#pop"), {"trigger": {"url-filter": "x"}, "action": {"type": "block"}}]
        kept, dropped = carve_out.carve(rules, {"#pop"})
        self.assertEqual(dropped, 2)
        self.assertEqual(len(kept), 2, "a rule left with no selectors is removed")
        self.assertEqual(kept[0]["action"]["selector"], "#keep, .other")
        self.assertEqual(kept[1]["action"]["type"], "block", "block rules are untouched")

    def test_keeps_triggers_of_rewritten_rules(self):
        kept, _ = carve_out.carve([self.hide("#a, #pop", **{"if-domain": ["*example.com"]})], {"#pop"})
        self.assertEqual(kept[0]["trigger"]["if-domain"], ["*example.com"])


if __name__ == "__main__":
    unittest.main()
