import "./globals.css";
export const metadata = { title: "SecOps Workbench", description: "Governed autonomous security operations" };
// Runs before paint, so the page never flashes the other theme.
const THEME = `try{var t=localStorage.getItem("secops.theme");document.documentElement.dataset.theme=t||(matchMedia("(prefers-color-scheme: light)").matches?"light":"dark")}catch(e){}`;
export default function RootLayout({ children }: { children: React.ReactNode }) {
  return (
    <html lang="en" suppressHydrationWarning>
      <head><script dangerouslySetInnerHTML={{ __html: THEME }} /></head>
      <body>{children}</body>
    </html>
  );
}
