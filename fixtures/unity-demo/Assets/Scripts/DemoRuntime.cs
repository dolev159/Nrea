using System;
using UnityEngine;

namespace Nrea.Demo
{
    /// <summary>
    /// Minimal runtime script for the NREA Unity demo fixture.
    /// Launch with "--self-test" to run the synthetic pricing rule, print a
    /// deterministic marker line and exit with 0 (pass) or 1 (fail).
    /// </summary>
    public sealed class DemoRuntime : MonoBehaviour
    {
        public const string SelfTestMarker = "NREA-UNITY-DEMO SELF-TEST PASS";

        private void Start()
        {
            string[] args = Environment.GetCommandLineArgs();
            bool selfTest = false;
            for (int i = 0; i < args.Length; i++)
            {
                if (string.Equals(args[i], "--self-test", StringComparison.OrdinalIgnoreCase))
                {
                    selfTest = true;
                    break;
                }
            }

            if (!selfTest)
            {
                Debug.Log("[NreaDemo] runtime ready; quote for 12 units at 10% = " + PricingRule.QuoteCents(12, 10));
                return;
            }

            int checks = PricingRule.SelfTest();
            if (checks > 0)
            {
                Debug.Log(SelfTestMarker + " checks=" + checks + " quote12=" + PricingRule.QuoteCents(12, 10));
                Application.Quit(0);
            }
            else
            {
                Debug.LogError("NREA-UNITY-DEMO SELF-TEST FAIL");
                Application.Quit(1);
            }
        }
    }
}
