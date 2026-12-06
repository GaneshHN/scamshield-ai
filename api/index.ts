import { createApp } from "../server.ts";

const app = await createApp({ serveFrontend: false });

export default app;
