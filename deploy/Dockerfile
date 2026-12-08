FROM mcr.microsoft.com/dotnet/sdk:10.0 AS build
WORKDIR /src
COPY Directory.Build.props .
COPY . .
RUN dotnet publish Dorbit.Hub/Dorbit.Hub.csproj -c Release -o /out

FROM mcr.microsoft.com/dotnet/aspnet:10.0
WORKDIR /app
COPY --from=build /out .
USER $APP_UID
EXPOSE 5080
ENTRYPOINT ["dotnet", "Dorbit.Hub.dll", "server", "start", "--urls", "http://0.0.0.0:5080", "--data", "/data"]
