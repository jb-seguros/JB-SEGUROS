export default async () => {
  return new Response(
    JSON.stringify({ ok: true, service: "crmjbseguros", route: "email" }),
    { status: 200, headers: { "content-type": "application/json" } }
  );
};
