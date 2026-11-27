import type { Metadata } from "next";
import Link from "next/link";
import { ThemeChoice, themeBootstrap } from "../components/theme";
import { productName } from "../lib/api";
import "./style.css";

export const metadata: Metadata = { title: `${productName} · Courses`, description: "Your programming courses and teaching assignments." };

export default function RootLayout({ children }: { children: React.ReactNode }) {
  return <html lang="en" suppressHydrationWarning><head><script dangerouslySetInnerHTML={{ __html: themeBootstrap }} /></head><body>
    <header className="site-header"><Link href="/" className="brand"><span className="brand-mark" aria-hidden="true">C</span><span>{productName}<small>VANGUARD CENTER</small></span></Link><nav aria-label="Main"><Link href="/">Courses</Link> · <Link href="/administration">Administration</Link> · <Link href="/authoring">Authoring</Link> · <Link href="/delivery">Delivery</Link> · <Link href="/reviews">Reviews</Link> · <Link href="/releases">My releases</Link></nav><ThemeChoice /></header>
    <main>{children}</main><footer>Vanguard Center · Computing education</footer>
  </body></html>;
}
